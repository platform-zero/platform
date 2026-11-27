#!/usr/bin/python3
"""Enter bounded printable-ASCII credentials in the already admitted Android guest.

The caller gates the QClient, emulator, original host and official package before use.
Only fixed shell source crosses host argv. One-use keycode events cross ADB stdin;
there is no password-bearing host argv, shell interpolation or persistent command file.
Android 34/36 keycombination/UI semantics still require real guest verification.
"""
if not __debug__:
    raise SystemExit('Optimized Python refused before imports or effects')

# US-keymap Android input KEYCODE_* events. In particular, do not attempt to
# shell-escape input text: the only dynamic shell input is a checked event name.
_PLAIN = {chr(code): 'KEYCODE_' + chr(code).upper() for code in range(ord('a'), ord('z') + 1)}
_PLAIN.update({chr(code): 'KEYCODE_' + chr(code) for code in range(ord('0'), ord('9') + 1)})
_PLAIN.update({
    ' ': 'KEYCODE_SPACE', '-': 'KEYCODE_MINUS', '=': 'KEYCODE_EQUALS',
    '[': 'KEYCODE_LEFT_BRACKET', ']': 'KEYCODE_RIGHT_BRACKET',
    '\\': 'KEYCODE_BACKSLASH', ';': 'KEYCODE_SEMICOLON',
    "'": 'KEYCODE_APOSTROPHE', ',': 'KEYCODE_COMMA',
    '.': 'KEYCODE_PERIOD', '/': 'KEYCODE_SLASH', '`': 'KEYCODE_GRAVE',
})
_SHIFTED = {chr(code): 'KEYCODE_' + chr(code) for code in range(ord('A'), ord('Z') + 1)}
_SHIFTED.update({
    '!': 'KEYCODE_1', '@': 'KEYCODE_2', '#': 'KEYCODE_3', '$': 'KEYCODE_4',
    '%': 'KEYCODE_5', '^': 'KEYCODE_6', '&': 'KEYCODE_7', '*': 'KEYCODE_8',
    '(': 'KEYCODE_9', ')': 'KEYCODE_0', '_': 'KEYCODE_MINUS',
    '+': 'KEYCODE_EQUALS', '{': 'KEYCODE_LEFT_BRACKET',
    '}': 'KEYCODE_RIGHT_BRACKET', '|': 'KEYCODE_BACKSLASH',
    ':': 'KEYCODE_SEMICOLON', '"': 'KEYCODE_APOSTROPHE',
    '<': 'KEYCODE_COMMA', '>': 'KEYCODE_PERIOD',
    '?': 'KEYCODE_SLASH', '~': 'KEYCODE_GRAVE',
})
# Eight key actions per ADB invocation keeps the existing 40s per-call budget
# bounded even for SHIFT combinations. A lost acknowledgement is uncertain:
# never retry that chunk or reconstruct the partially typed password.
_CHUNK = 8
_KEYEVENT_SCRIPT = '''
set -eu
IFS= read -r header || exit 1
case "$header" in COUNT_[1-8]) ;; *) exit 1;; esac
expected=${header#COUNT_}
count=0
while [ "$count" -lt "$expected" ]; do
    IFS= read -r event || exit 1
    case "$event" in
        KEYCODE_[A-Z]|KEYCODE_[0-9]|KEYCODE_SPACE|KEYCODE_MINUS|KEYCODE_EQUALS|KEYCODE_LEFT_BRACKET|KEYCODE_RIGHT_BRACKET|KEYCODE_BACKSLASH|KEYCODE_SEMICOLON|KEYCODE_APOSTROPHE|KEYCODE_COMMA|KEYCODE_PERIOD|KEYCODE_SLASH|KEYCODE_GRAVE)
            input keyevent "$event" >/dev/null || exit 1 ;;
        KEYCODE_SHIFT_LEFT+KEYCODE_[A-Z]|KEYCODE_SHIFT_LEFT+KEYCODE_[0-9]|KEYCODE_SHIFT_LEFT+KEYCODE_MINUS|KEYCODE_SHIFT_LEFT+KEYCODE_EQUALS|KEYCODE_SHIFT_LEFT+KEYCODE_LEFT_BRACKET|KEYCODE_SHIFT_LEFT+KEYCODE_RIGHT_BRACKET|KEYCODE_SHIFT_LEFT+KEYCODE_BACKSLASH|KEYCODE_SHIFT_LEFT+KEYCODE_SEMICOLON|KEYCODE_SHIFT_LEFT+KEYCODE_APOSTROPHE|KEYCODE_SHIFT_LEFT+KEYCODE_COMMA|KEYCODE_SHIFT_LEFT+KEYCODE_PERIOD|KEYCODE_SHIFT_LEFT+KEYCODE_SLASH|KEYCODE_SHIFT_LEFT+KEYCODE_GRAVE)
            input keycombination KEYCODE_SHIFT_LEFT "${event#KEYCODE_SHIFT_LEFT+}" >/dev/null || exit 1 ;;
        *) exit 1 ;;
    esac
    count=$((count+1))
done
extra=''
if IFS= read -r extra || [ -n "$extra" ]; then exit 1; fi
test "$count" -eq "$expected"
'''


def enter_password(context, password, device, service):
    """Enter every character or fail closed; never echo, log or retry uncertain input.

    Context-specific package/API/guest gates are deliberately retained by callers
    and by their injected a12_private.android_device transport, not replaced here.
    """
    bounds = {'homeassistant': (8, 512), 'jellyfin': (12, 256)}
    if service not in bounds or not isinstance(password, str) or not (
            bounds[service][0] <= len(password) <= bounds[service][1]):
        raise ValueError('Unsupported Android credential length or service; no device input sent')
    # Validate the ENTIRE password before even the first keyevent, including NUL,
    # newlines, DEL, non-ASCII and any unsupported codepoint. No truncation.
    if any(character not in _PLAIN and character not in _SHIFTED for character in password):
        raise ValueError('Unsupported Android credential character; no device input sent')
    events = [(_PLAIN[character] if character in _PLAIN else
        'KEYCODE_SHIFT_LEFT+' + _SHIFTED[character]) for character in password]
    for start in range(0, len(events), _CHUNK):
        selected = events[start:start + _CHUNK]
        payload = ('COUNT_' + str(len(selected)) + '\n' + '\n'.join(selected) + '\n').encode('ascii')
        try:
            output = device(context, 'shell', 'sh', '-c', _KEYEVENT_SCRIPT, input_bytes=payload)
            if output:
                raise ValueError('Unexpected official Android input output')
        except Exception:
            raise ValueError('Official Android credential entry uncertain; no replay') from None
