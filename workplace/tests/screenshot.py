"""Opt-in rendering of the visible SSH terminal grid at a single synthetic checkpoint."""
import hashlib
import json
from pathlib import Path
import re

from PIL import Image, ImageDraw, ImageFont


def review(session, lane_id, stage):
    import pyte
    # Fresh diagnostic home only. Don't persist scrollback, escape sequences or client logs.
    if stage not in ('install','restart','replace'):
        raise ValueError('unknown checkpoint')
    session.send('clear; id; pwd; pi --version && tuios --version && echo Worklane:$P0_LANE_ID && '
                 'test "$(cat ~/identity)" = "$P0_LANE_ID" && echo Home:' + stage +
                 ' && echo Kernel:$(cut -c 1-8 /proc/sys/kernel/random/boot_id) && echo Reattached:$(id -un)')
    session.wait('review', 'Reattached:lane')
    grid = pyte.Screen(160, 54)
    stream = pyte.Stream(grid)
    raw = session.tmux('capture-pane', '-p', '-e')
    if '\x1b]' in raw:
        raise RuntimeError('unexpected terminal control string')
    stream.feed(raw.rstrip('\n').replace('\n', '\r\n'))
    visible = '\n'.join(grid.display)
    if (not all(text in visible for text in ('Worklane:'+lane_id, 'Reattached:lane', 'uid=1000(lane)',
                                            '/home/lane', 'tuios version', 'lane@','Home:'+stage,'Kernel:')) or
            re.search('password|token|secret|login|https?://|authorization|credential|private key', visible, re.I)):
        raise RuntimeError('unsafe or incomplete review')
    colors = dict(default='#dfe8f4', black='#111827', white='#ffffff', red='#ff8170',
                  green='#7ed491', blue='#88b1fa', cyan='#7dd3fc', magenta='#c4a3ed', yellow='#fcdc85')

    def color(name):
        if re.fullmatch('[0-9a-fA-F]{6}', name):
            return '#'+name
        return colors.get(name.removeprefix('bright'), colors['default'])

    image = Image.new('RGB', (1920,1080), '#111827')
    draw = ImageDraw.Draw(image)
    font = ImageFont.truetype('/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf', 18)
    for y in range(54):
        for x in range(160):
            cell = grid.buffer[y][x]
            fg, bg = color(cell.fg), color(cell.bg) if cell.bg != 'default' else '#111827'
            if cell.reverse:
                fg, bg = bg, fg
            draw.rectangle((12*x,20*y,12*x+11,20*y+19), fill=bg)
            draw.text((12*x,20*y), cell.data, font=font, fill=fg)
    out = Path('screenshots')
    out.mkdir(mode=0o700,exist_ok=True)
    path = out/(stage+'.png')
    with path.open('xb') as fp:
        image.save(fp, format='PNG')
    with Image.open(path) as check:
        check.load()
        if check.size != image.size or check.tobytes() != image.tobytes() or path.stat().st_mode & 0o077:
            raise RuntimeError('invalid review file')
    print(json.dumps(dict(source='tmux-visible-grid', checkpoint=stage, file=str(path), width=image.width,
                          height=image.height, sha256=hashlib.sha256(path.read_bytes()).hexdigest())), flush=True)
