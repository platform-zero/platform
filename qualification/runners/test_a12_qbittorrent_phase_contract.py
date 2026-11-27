"""Source-only original-torrent admission faults; no network or native effects."""
import importlib.util
from pathlib import Path
import unittest

spec = importlib.util.spec_from_file_location('qualified_private_torrent', Path(__file__).with_name('qbittorrent-native.py'))
case = importlib.util.module_from_spec(spec)
spec.loader.exec_module(case)


def bencode(value):
    if type(value) is int:
        return b'i' + str(value).encode() + b'e'
    if type(value) is bytes:
        return str(len(value)).encode() + b':' + value
    return b'd' + b''.join(bencode(key) + bencode(value[key]) for key in sorted(value)) + b'e'


class OriginalTorrentContract(unittest.TestCase):
    def info(self):
        return {b'length': 131072, b'name': b'p0v3-original-private.bin',
                b'piece length': 262144, b'pieces': b'0' * 20, b'private': 1}

    def test_exact_private_trackerless_torrent_and_length(self):
        digest, size = case.parse_torrent(bencode({b'info': self.info()}))
        self.assertEqual(40, len(digest))
        self.assertEqual(131072, size)

    def test_tracker_and_public_swarm_cannot_enter_original_state(self):
        with self.assertRaises(ValueError):
            case.parse_torrent(bencode({b'announce': b'http://tracker.example.invalid', b'info': self.info()}))
        public = self.info(); public[b'private'] = 0
        with self.assertRaises(ValueError):
            case.parse_torrent(bencode({b'info': public}))
        with self.assertRaises(ValueError):
            case.parse_torrent(bencode({b'info': self.info()}) + b'garbage')


if __name__ == '__main__':
    unittest.main()
