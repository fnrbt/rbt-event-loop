/// Event loop implementation using io_uring
/// Modern Linux async I/O with F# Span/Memory
module Rbt.EventLoop.EventLoop

open System
open System.Buffers
open System.Collections.Generic
open System.Runtime.InteropServices
open Microsoft.FSharp.NativeInterop
open Rbt.EventLoop.WlCore

#nowarn "9"  // Unverifiable IL due to native interop

/// Poll event flags
[<Flags>]
type PollFlags =
    | None = 0u
    | In = 0x0001u      // POLLIN
    | Out = 0x0004u     // POLLOUT
    | Err = 0x0008u     // POLLERR
    | Hup = 0x0010u     // POLLHUP
    | Rdhup = 0x2000u   // POLLRDHUP

/// io_uring operation types
module IoUringOp =
    let Nop = 0uy
    let PollAdd = 6uy
    let PollRemove = 7uy
    let RecvMsg = 5uy
    let SendMsg = 9uy
    let Read = 22uy
    let Write = 23uy

/// Submission queue entry (64 bytes)
[<Struct; StructLayout(LayoutKind.Sequential, Size = 64)>]
type IoUringSqe =
    val mutable Opcode: byte
    val mutable Flags: byte
    val mutable IoPrio: uint16
    val mutable Fd: int32
    val mutable Off: uint64
    val mutable Addr: uint64
    val mutable Len: uint32
    val mutable OpFlags: uint32
    val mutable UserData: uint64
    val mutable BufIndex: uint16
    val mutable Personality: uint16
    val mutable SpliceFdIn: int32
    val mutable Addr3: uint64
    val mutable Pad2: uint64

/// Completion queue entry (16 bytes)
[<Struct; StructLayout(LayoutKind.Sequential)>]
type IoUringCqe =
    val mutable UserData: uint64
    val mutable Res: int32
    val mutable Flags: uint32

/// SQ ring offsets
[<Struct; StructLayout(LayoutKind.Sequential)>]
type IoUringSqringOffsets =
    val mutable Head: uint32
    val mutable Tail: uint32
    val mutable RingMask: uint32
    val mutable RingEntries: uint32
    val mutable Flags: uint32
    val mutable Dropped: uint32
    val mutable Array: uint32
    val mutable Resv1: uint32
    val mutable UserAddr: uint64

/// CQ ring offsets
[<Struct; StructLayout(LayoutKind.Sequential)>]
type IoUringCqringOffsets =
    val mutable Head: uint32
    val mutable Tail: uint32
    val mutable RingMask: uint32
    val mutable RingEntries: uint32
    val mutable Overflow: uint32
    val mutable Cqes: uint32
    val mutable Flags: uint32
    val mutable Resv1: uint32
    val mutable UserAddr: uint64

/// io_uring setup parameters
[<Struct; StructLayout(LayoutKind.Sequential)>]
type IoUringParams =
    val mutable SqEntries: uint32
    val mutable CqEntries: uint32
    val mutable Flags: uint32
    val mutable SqThreadCpu: uint32
    val mutable SqThreadIdle: uint32
    val mutable Features: uint32
    val mutable WqFd: uint32
    val mutable Resv0: uint32
    val mutable Resv1: uint32
    val mutable Resv2: uint32
    val mutable SqOff: IoUringSqringOffsets
    val mutable CqOff: IoUringCqringOffsets

/// pollfd for blocking on io_uring ring fd with timeout
[<Struct; StructLayout(LayoutKind.Sequential)>]
type Pollfd =
    val mutable Fd: int32
    val mutable Events: int16
    val mutable Revents: int16

/// Native interop
module private Native =
    let SYS_IO_URING_SETUP = 425n
    let SYS_IO_URING_ENTER = 426n

    [<DllImport("libc", SetLastError = true)>]
    extern nativeint syscall(nativeint number, uint32 entries, IoUringParams& p)

    [<DllImport("libc", SetLastError = true, EntryPoint = "syscall")>]
    extern nativeint syscall_enter(nativeint number, int fd, uint32 toSubmit, uint32 minComplete, uint32 flags, nativeint sigset)

    [<DllImport("libc", SetLastError = true)>]
    extern int poll(Pollfd& fds, unativeint nfds, int timeout)

    [<DllImport("libc", SetLastError = true)>]
    extern nativeint mmap(nativeint addr, unativeint length, int prot, int flags, int fd, int64 offset)

    [<DllImport("libc", SetLastError = true)>]
    extern int munmap(nativeint addr, unativeint length)

    [<DllImport("libc", SetLastError = true)>]
    extern int close(int fd)

    [<Literal>]
    let PROT_READ = 0x1
    [<Literal>]
    let PROT_WRITE = 0x2
    [<Literal>]
    let MAP_SHARED = 0x01
    [<Literal>]
    let MAP_POPULATE = 0x08000
    [<Literal>]
    let IORING_ENTER_GETEVENTS = 1u
    [<Literal>]
    let IORING_OFF_SQ_RING = 0L
    [<Literal>]
    let IORING_OFF_CQ_RING = 0x8000000L
    [<Literal>]
    let IORING_OFF_SQES = 0x10000000L

/// io_uring ring wrapper
type IoUringRing private (ringFd: int, sqPtr: nativeint, cqPtr: nativeint, sqesPtr: nativeint,
                          sqSize: unativeint, cqSize: unativeint, sqesSize: unativeint,
                          sqEntries: uint32, cqEntries: uint32,
                          sqOffHead: uint32, sqOffTail: uint32, sqOffMask: uint32, sqOffArray: uint32,
                          cqOffHead: uint32, cqOffTail: uint32, cqOffMask: uint32, cqOffCqes: uint32) =

    let sqMask = NativePtr.read (NativePtr.ofNativeInt<uint32> (sqPtr + nativeint sqOffMask))
    let cqMask = NativePtr.read (NativePtr.ofNativeInt<uint32> (cqPtr + nativeint cqOffMask))
    let sqHead = NativePtr.ofNativeInt<uint32> (sqPtr + nativeint sqOffHead)
    let sqTail = NativePtr.ofNativeInt<uint32> (sqPtr + nativeint sqOffTail)
    let sqArray = NativePtr.ofNativeInt<uint32> (sqPtr + nativeint sqOffArray)
    let sqes = NativePtr.ofNativeInt<IoUringSqe> sqesPtr
    let cqHead = NativePtr.ofNativeInt<uint32> (cqPtr + nativeint cqOffHead)
    let cqTail = NativePtr.ofNativeInt<uint32> (cqPtr + nativeint cqOffTail)
    let cqes = NativePtr.ofNativeInt<IoUringCqe> (cqPtr + nativeint cqOffCqes)

    let mutable disposed = false
    let mutable pendingSubmits = 0u

    static member Create(entries: uint32) =
        let mutable p = IoUringParams()
        let fd = int (Native.syscall(Native.SYS_IO_URING_SETUP, entries, &p))
        if fd < 0 then
            failwithf "io_uring_setup failed: %d" (Marshal.GetLastWin32Error())

        let sqRingSize = unativeint (p.SqOff.Array + p.SqEntries * 4u)
        let cqRingSize = unativeint (p.CqOff.Cqes + p.CqEntries * uint32 sizeof<IoUringCqe>)
        let sqesSize = unativeint (p.SqEntries * uint32 sizeof<IoUringSqe>)

        let sqPtr = Native.mmap(0n, sqRingSize, Native.PROT_READ ||| Native.PROT_WRITE,
                                Native.MAP_SHARED ||| Native.MAP_POPULATE, fd, Native.IORING_OFF_SQ_RING)
        let cqPtr = Native.mmap(0n, cqRingSize, Native.PROT_READ ||| Native.PROT_WRITE,
                                Native.MAP_SHARED ||| Native.MAP_POPULATE, fd, Native.IORING_OFF_CQ_RING)
        let sqesPtr = Native.mmap(0n, sqesSize, Native.PROT_READ ||| Native.PROT_WRITE,
                                  Native.MAP_SHARED ||| Native.MAP_POPULATE, fd, Native.IORING_OFF_SQES)

        if sqPtr = -1n || cqPtr = -1n || sqesPtr = -1n then
            Native.close(fd) |> ignore
            failwith "mmap failed for io_uring"

        new IoUringRing(fd, sqPtr, cqPtr, sqesPtr, sqRingSize, cqRingSize, sqesSize,
                        p.SqEntries, p.CqEntries,
                        p.SqOff.Head, p.SqOff.Tail, p.SqOff.RingMask, p.SqOff.Array,
                        p.CqOff.Head, p.CqOff.Tail, p.CqOff.RingMask, p.CqOff.Cqes)

    member _.RingFd = ringFd

    member _.GetSqe() : IoUringSqe nativeptr voption =
        let tail = NativePtr.read sqTail
        let head = NativePtr.read sqHead
        if tail - head < sqEntries then
            let idx = tail &&& sqMask
            ValueSome (NativePtr.add sqes (int idx))
        else
            ValueNone

    member _.SubmitSqe() =
        let tail = NativePtr.read sqTail
        NativePtr.write (NativePtr.add sqArray (int (tail &&& sqMask))) (tail &&& sqMask)
        System.Threading.Thread.MemoryBarrier()
        NativePtr.write sqTail (tail + 1u)
        pendingSubmits <- pendingSubmits + 1u

    member _.Enter(toSubmit: uint32, minComplete: uint32) =
        let flags = if minComplete > 0u then Native.IORING_ENTER_GETEVENTS else 0u
        int (Native.syscall_enter(Native.SYS_IO_URING_ENTER, ringFd, toSubmit, minComplete, flags, 0n))

    /// Submit all pending SQEs and optionally wait for completions
    member this.Submit(minComplete: uint32) =
        let toSubmit = pendingSubmits
        pendingSubmits <- 0u
        this.Enter(toSubmit, minComplete)

    member _.GetCqes(buffer: Span<IoUringCqe>) : int =
        let mutable head = NativePtr.read cqHead
        let tail = NativePtr.read cqTail
        let mutable count = 0
        while head <> tail && count < buffer.Length do
            let idx = head &&& cqMask
            buffer.[count] <- NativePtr.read (NativePtr.add cqes (int idx))
            count <- count + 1
            head <- head + 1u
        if count > 0 then
            System.Threading.Thread.MemoryBarrier()
            NativePtr.write cqHead head
        count

    member _.Dispose() =
        if not disposed then
            disposed <- true
            Native.munmap(sqPtr, sqSize) |> ignore
            Native.munmap(cqPtr, cqSize) |> ignore
            Native.munmap(sqesPtr, sqesSize) |> ignore
            Native.close(ringFd) |> ignore

    interface IDisposable with
        member this.Dispose() = this.Dispose()

/// Event callback
type FdCallback = int * PollFlags * Memory<byte> -> unit
type TimerCallback = unit -> bool
type IdleCallback = unit -> unit

/// Completion callback for raw io_uring operations
type IoOpCallback = int32 -> unit

/// Event source types
type EventSourceKind =
    | FdPollSource of fd: int * events: PollFlags * callback: FdCallback
    | TimerSource of callback: TimerCallback * intervalNs: int64 * nextFireNs: int64
    | IdleSource of callback: IdleCallback
    | IoOpSource of callback: IoOpCallback

type EventSource = {
    Id: uint64
    mutable Enabled: bool
    mutable Kind: EventSourceKind
}

/// Monotonic nanoseconds without int64 overflow.
/// Stopwatch.Frequency is 1e9 on Linux (.NET uses clock_gettime),
/// so GetTimestamp() already returns nanoseconds — multiplying by 1e9 overflows.
let private nowNs () =
    let t = System.Diagnostics.Stopwatch.GetTimestamp()
    let freq = System.Diagnostics.Stopwatch.Frequency
    if freq = 1_000_000_000L then t
    else int64 (float t * (1_000_000_000.0 / float freq))

/// io_uring based event loop
type IoUringEventLoop(queueDepth: uint32) =
    let ring = IoUringRing.Create(queueDepth)
    let sources = Dictionary<uint64, EventSource>()
    let mutable nextId = 1UL
    let mutable running = false
    let destroySignal = WlSignal<unit>()
    let cqeBuffer = Array.zeroCreate<IoUringCqe> 64

    new() = new IoUringEventLoop(256u)

    member _.DestroySignal = destroySignal

    member this.AddFd(fd: int, events: PollFlags, callback: FdCallback) : EventSource =
        let id = nextId
        nextId <- nextId + 1UL
        let source = { Id = id; Enabled = true; Kind = FdPollSource(fd, events, callback) }
        sources.[id] <- source
        this.SubmitPoll(fd, events, id)
        source

    member private _.SubmitPoll(fd: int, events: PollFlags, userData: uint64) =
        match ring.GetSqe() with
        | ValueSome sqe ->
            let mutable s = IoUringSqe()  // zero-initialized
            s.Opcode <- IoUringOp.PollAdd
            s.Fd <- fd
            s.OpFlags <- uint32 events
            s.UserData <- userData
            NativePtr.write sqe s
            ring.SubmitSqe()
        | ValueNone ->
            failwith "SQ full"

    member _.AddTimer(intervalMs: int, callback: TimerCallback) : EventSource =
        let id = nextId
        nextId <- nextId + 1UL
        let intervalNs = int64 intervalMs * 1_000_000L
        let now = nowNs()
        let source = { Id = id; Enabled = true; Kind = TimerSource(callback, intervalNs, now + intervalNs) }
        sources.[id] <- source
        source

    member _.AddIdle(callback: IdleCallback) : EventSource =
        let id = nextId
        nextId <- nextId + 1UL
        let source = { Id = id; Enabled = true; Kind = IdleSource(callback) }
        sources.[id] <- source
        source

    /// Submit a raw io_uring SQE. The setup function configures the SQE (opcode, fd, addr, etc.).
    /// The callback fires on completion with the result (e.g. bytes transferred or -errno).
    member _.SubmitOp(setup: IoUringSqe nativeptr -> unit, onComplete: IoOpCallback) : EventSource =
        let id = nextId
        nextId <- nextId + 1UL
        let source = { Id = id; Enabled = true; Kind = IoOpSource(onComplete) }
        sources.[id] <- source
        match ring.GetSqe() with
        | ValueSome sqe ->
            // Zero the SQE before setup to avoid stale fields
            NativePtr.write sqe (IoUringSqe())
            setup sqe
            // Stamp our user data after the caller's setup
            let mutable s = NativePtr.read sqe
            s.UserData <- id
            NativePtr.write sqe s
            ring.SubmitSqe()
        | ValueNone -> failwith "SQ full"
        source

    member _.RemoveSource(source: EventSource) =
        source.Enabled <- false
        sources.Remove(source.Id) |> ignore

    member private _.GetTimeoutMs() =
        let now = nowNs()
        let mutable minMs = 1000
        let hasIdle = sources.Values |> Seq.exists (fun s ->
            s.Enabled && match s.Kind with IdleSource _ -> true | _ -> false)
        if hasIdle then 0
        else
            for kvp in sources do
                match kvp.Value.Kind with
                | TimerSource(_, _, nextFireNs) when kvp.Value.Enabled ->
                    let diffMs = int ((nextFireNs - now) / 1_000_000L)
                    if diffMs < minMs then minMs <- max 0 diffMs
                | _ -> ()
            minMs

    member private _.ProcessTimers() =
        let now = nowNs()
        let toRemove = ResizeArray<uint64>()
        // Snapshot timer sources before iterating — callbacks may add new sources
        let timers =
            sources.Values
            |> Seq.filter (fun s -> s.Enabled && match s.Kind with TimerSource _ -> true | _ -> false)
            |> Seq.toArray
        for source in timers do
            match source.Kind with
            | TimerSource(callback, intervalNs, nextFireNs) when nextFireNs <= now ->
                if callback() then
                    source.Kind <- TimerSource(callback, intervalNs, now + intervalNs)
                else
                    toRemove.Add(source.Id)
            | _ -> ()
        for id in toRemove do sources.Remove(id) |> ignore

    member private _.ProcessIdles() =
        let idles = sources.Values
                    |> Seq.filter (fun s -> s.Enabled && match s.Kind with IdleSource _ -> true | _ -> false)
                    |> Seq.toArray
        for source in idles do
            match source.Kind with
            | IdleSource callback ->
                callback()
                sources.Remove(source.Id) |> ignore
            | _ -> ()

    member private this.ProcessCqes(count: int) =
        let mutable processed = 0
        for i in 0 .. count - 1 do
            let cqe = cqeBuffer.[i]
            match sources.TryGetValue(cqe.UserData) with
            | true, source when source.Enabled ->
                match source.Kind with
                | FdPollSource(fd, events, callback) ->
                    let flagValue = if cqe.Res < 0 then 0u else uint32 cqe.Res
                    let flags : PollFlags = LanguagePrimitives.EnumOfValue flagValue
                    callback(fd, flags, Memory.Empty)
                    if source.Enabled then
                        this.SubmitPoll(fd, events, source.Id)
                | IoOpSource(callback) ->
                    callback(cqe.Res)
                    sources.Remove(source.Id) |> ignore  // one-shot
                | _ -> ()
                processed <- processed + 1
            | _ -> ()
        processed

    member this.Dispatch(timeoutMs: int) =
        this.ProcessIdles()
        this.ProcessTimers()

        let actualTimeout = min timeoutMs (this.GetTimeoutMs())

        // Flush pending SQEs (poll re-arms, etc.) — non-blocking
        ring.Submit(0u) |> ignore

        // Non-blocking drain of CQEs
        let span = Span<IoUringCqe>(cqeBuffer)
        let count = ring.GetCqes(span)

        if count > 0 then
            this.ProcessCqes(count)
        elif actualTimeout > 0 then
            // poll() on ring fd for timeout — io_uring_enter with IORING_ENTER_EXT_ARG
            // blocked forever on kernel 6.17 (suspected P/Invoke struct marshaling issue
            // with IoUringGeteventsArg.Ts pointer field). poll() is equivalent cost.
            let mutable pfd = Pollfd()
            pfd.Fd <- ring.RingFd
            pfd.Events <- 1s  // POLLIN
            Native.poll(&pfd, 1un, actualTimeout) |> ignore
            let count2 = ring.GetCqes(span)
            if count2 > 0 then
                this.ProcessCqes(count2) |> ignore
            0
        else
            0  // idles pending, return immediately

    member this.Run() =
        running <- true
        while running do this.Dispatch(1000) |> ignore

    member _.Terminate() = running <- false

    member _.Destroy() =
        destroySignal.Emit(())
        ring.Dispose()
        sources.Clear()

    interface IDisposable with
        member this.Dispose() = this.Destroy()

type WlEventLoop = IoUringEventLoop
