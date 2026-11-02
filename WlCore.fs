/// Core Wayland-style types ported from wlroots
/// This mirrors wl_list, wl_signal, wl_listener patterns
module Rbt.EventLoop.WlCore

open System
open System.Collections.Generic

/// Intrusive doubly-linked list node (mirrors wl_list)
/// In wlroots this is embedded in structs for O(1) insertion/removal
[<Struct>]
type WlListLink = {
    mutable Prev: WlListLink option
    mutable Next: WlListLink option
}

/// A typed intrusive list that owns its elements
type WlList<'T>() =
    let items = LinkedList<'T>()

    member _.Insert(item: 'T) = items.AddFirst(item) |> ignore
    member _.Append(item: 'T) = items.AddLast(item) |> ignore
    member _.Remove(item: 'T) = items.Remove(item) |> ignore
    member _.IsEmpty = items.Count = 0
    member _.Length = items.Count
    member _.Items = items :> IEnumerable<'T>
    member _.ForEach(f: 'T -> unit) = for item in items do f item
    member _.Clear() = items.Clear()

/// Event handler callback type (mirrors wl_notify_func_t)
type WlNotifyFunc<'T> = 'T -> unit

/// Listener that can be attached to signals (mirrors wl_listener)
type WlListener<'T> = {
    Notify: WlNotifyFunc<'T>
    mutable Link: WlListLink
}

/// Signal for event dispatch (mirrors wl_signal)
/// Allows multiple listeners to subscribe to events
type WlSignal<'T>() =
    let listeners = WlList<WlListener<'T>>()

    /// Add a listener to this signal
    member _.Add(listener: WlListener<'T>) =
        listeners.Append(listener)

    /// Remove a listener from this signal
    member _.Remove(listener: WlListener<'T>) =
        listeners.Remove(listener)

    /// Emit the signal to all listeners (mirrors wl_signal_emit_mutable)
    member _.Emit(data: 'T) =
        // Copy to list first to allow listeners to remove themselves
        let currentListeners = listeners.Items |> Seq.toList
        for listener in currentListeners do
            listener.Notify data

/// Helper to create a listener
let createListener<'T> (notify: WlNotifyFunc<'T>) : WlListener<'T> =
    { Notify = notify; Link = { Prev = None; Next = None } }

/// Resource lifecycle events (common pattern in wlroots)
type DestroySignal = WlSignal<unit>

/// Box structure for geometry (mirrors wlr_box)
[<Struct>]
type WlrBox = {
    X: int
    Y: int
    Width: int
    Height: int
}

module WlrBox =
    let empty = { X = 0; Y = 0; Width = 0; Height = 0 }
    let create x y w h = { X = x; Y = y; Width = w; Height = h }
    let contains (box: WlrBox) x y =
        x >= box.X && x < box.X + box.Width &&
        y >= box.Y && y < box.Y + box.Height

/// Fractional coordinate (used for high-DPI)
[<Struct>]
type WlrFBox = {
    X: float
    Y: float
    Width: float
    Height: float
}

/// Buffer capabilities (mirrors WLR_BUFFER_CAP_*)
[<Flags>]
type BufferCaps =
    | None = 0
    | DataPtr = 1
    | Dmabuf = 2
    | Shm = 4

/// Edge flags for resize operations (mirrors WLR_EDGE_*)
[<Flags>]
type WlrEdge =
    | None = 0
    | Top = 1
    | Bottom = 2
    | Left = 4
    | Right = 8
