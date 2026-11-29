"""Owned test window on the real X11 desktop; never types in another app."""
import json
import ctypes as C
import os
import signal
import sys
import tkinter as tk
from pathlib import Path

from wire import private_write


class CoreKey(C.Structure):
    _fields_ = [('type', C.c_int), ('serial', C.c_ulong), ('send_event', C.c_int),
               ('display', C.c_void_p), ('window', C.c_ulong), ('root', C.c_ulong),
               ('subwindow', C.c_ulong), ('time', C.c_ulong), ('x', C.c_int),
               ('y', C.c_int), ('x_root', C.c_int), ('y_root', C.c_int),
               ('state', C.c_uint), ('keycode', C.c_uint), ('same_screen', C.c_int)]


class CoreEvent(C.Union):
    _fields_ = [('key', CoreKey), ('padding', C.c_long * 24)]


def main(directory):
    directory = Path(directory)
    root = tk.Tk()
    root.title('Remote Link · 安全测试窗口')
    root.geometry('400x240+100+100')
    root.overrideredirect(True)
    root.configure(bg='#165ddd')
    # Coordinates 120..175,120..175 are exclusively this solid test patch.
    canvas = tk.Canvas(root, width=100, height=100, bg='#165ddd', highlightthickness=0, cursor='left_ptr')
    canvas.place(x=5, y=5)
    entry = tk.Entry(root, cursor='xterm')
    entry.place(x=15, y=140, width=320, height=28)
    x = C.CDLL('libX11.so.6')
    x.XOpenDisplay.argtypes, x.XOpenDisplay.restype = [C.c_char_p], C.c_void_p
    x.XSetInputFocus.argtypes = [C.c_void_p, C.c_ulong, C.c_int, C.c_ulong]
    x.XGetInputFocus.argtypes = [C.c_void_p, C.POINTER(C.c_ulong), C.POINTER(C.c_int)]
    x.XSync.argtypes = [C.c_void_p, C.c_int]
    x.XCloseDisplay.argtypes = [C.c_void_p]
    x.XSelectInput.argtypes = [C.c_void_p, C.c_ulong, C.c_long]
    x.XPending.argtypes = [C.c_void_p]
    x.XNextEvent.argtypes = [C.c_void_p, C.POINTER(CoreEvent)]
    x.XkbKeycodeToKeysym.argtypes = [C.c_void_p, C.c_uint, C.c_uint, C.c_uint]
    x.XkbKeycodeToKeysym.restype = C.c_ulong
    x.XKeysymToString.argtypes = [C.c_ulong]
    x.XKeysymToString.restype = C.c_char_p
    display = x.XOpenDisplay(None)
    if not display:
        raise ValueError('owned probe X11 connection unavailable')
    root.update_idletasks()
    # Subscribe only to our own test entry, never root/global keyboard events.
    # This independent connection does not open an input method. Comparing it
    # with Tk's filtered events isolates XIM replay without disabling the user's
    # input method or recording keys typed in another application.
    x.XSelectInput(display, entry.winfo_id(), 1 | 2)
    x.XSync(display, 0)
    core_key_sequence = []

    def drain_core(record=True):
        for _ in range(256):
            if not x.XPending(display):
                break
            event = CoreEvent()
            x.XNextEvent(display, C.byref(event))
            if record and event.key.type == 2 and event.key.window == entry.winfo_id() and len(core_key_sequence) < 64:
                symbol = x.XkbKeycodeToKeysym(display, event.key.keycode, 0, int(bool(event.key.state & 1)))
                name = x.XKeysymToString(symbol)
                core_key_sequence.append(name.decode('ascii') if name else 'unknown')
    # This undecorated probe has no WM focus-on-click rule. Focus only this
    # owned entry in response to the actual remote pointer event.
    def focus_entry(_event):
        entry.focus_force()
        # Tk's local focus bookkeeping can disagree with GNOME's core X11
        # keyboard focus for an override-redirect window. This is test-window
        # setup only, never a product override of another application's focus.
        x.XSetInputFocus(display, entry.winfo_id(), 2, 0)
        x.XSync(display, 0)
    entry.bind('<Button-1>', focus_entry)
    tk.Label(root, text='仅在此窗口验证 P2P 键鼠，不操作其他应用',
        bg='#165ddd', fg='white').place(x=15, y=200)
    clicks = [0]
    pointer = {}
    key_events = [0]
    key_sequence = []
    def clicked(event):
        clicks[0] += 1
        pointer.update({'entry': event.widget is entry, 'x': event.x_root, 'y': event.y_root})
    root.bind('<ButtonPress>', clicked)
    def keyed(event):
        key_events[0] += 1
        if len(key_sequence) < 64:
            key_sequence.append(event.keysym)
    root.bind('<KeyPress>', keyed)
    old_clipboard = None
    try:
        old_clipboard = root.clipboard_get()
    except tk.TclError:
        pass
    last_command = None
    marker = None
    def stop(*_args):
        if old_clipboard is not None:
            root.clipboard_clear()
            root.clipboard_append(old_clipboard)
            root.update()
        root.destroy()
        x.XCloseDisplay(display)
    for sig in (signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, stop)
    def update():
        nonlocal last_command, marker
        command = directory / 'probe-command.json'
        if command.is_file():
            value = json.loads(command.read_text())
            if value.get('nonce') != last_command:
                last_command = value.get('nonce')
                marker = value.get('marker')
                if value.get('op') == 'set-clipboard':
                    root.clipboard_clear()
                    root.clipboard_append(marker)
                elif value.get('op') == 'reset-input':
                    entry.delete(0, 'end')
                    clicks[0] = 0
                    key_events[0] = 0
                    key_sequence.clear()
                    drain_core(False)
                    core_key_sequence.clear()
        drain_core()
        matched = False
        if marker:
            try:
                matched = root.clipboard_get() == marker
            except tk.TclError:
                pass
        actual_focus, revert = C.c_ulong(), C.c_int()
        x.XGetInputFocus(display, C.byref(actual_focus), C.byref(revert))
        private_write(directory / 'probe.json', json.dumps({'clicks': clicks[0], 'typed': entry.get(),
            'clipboard_matches': matched, 'nonce': last_command, 'x': root.winfo_rootx(),
            'y': root.winfo_rooty(), 'width': root.winfo_width(), 'height': root.winfo_height(),
            'entry_focus': root.focus_get() is entry, 'pointer': pointer, 'key_events': key_events[0],
            'key_sequence': key_sequence,
            'core_key_sequence': core_key_sequence,
            'probe_pid': os.getpid(), 'core_entry_focus': actual_focus.value == entry.winfo_id()}))
        root.after(100, update)
    root.lift()
    update()
    root.mainloop()


if __name__ == '__main__':
    os.umask(0o077)
    main(sys.argv[1])
