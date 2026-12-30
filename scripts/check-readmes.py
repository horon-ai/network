"""Check the public landing pages without requiring a network connection."""
import re
from pathlib import Path

root = Path(__file__).resolve().parents[1]
pages = [root / 'README.md', root / 'README.ko.md']


def contract(path):
    text = path.read_text(encoding='utf-8')
    links = re.findall(r'(?:\]\(|(?:href|src|srcset)=")([^\s")]+)', text)
    for link in links:
        if not link.startswith(('https://', '#')):
            target = (root / link.split('#')[0]).resolve()
            if not target.is_relative_to(root) or not target.is_file():
                raise SystemExit(f'{path.name} links to missing {link}')
    other = next(p.name for p in pages if p != path)
    if other not in links:
        raise SystemExit(f'{path.name} must link to {other}')
    return (re.findall(r'^##+ ', text, re.M), re.findall(r'```.*?```', text, re.S),
            [link.replace('chat-ko.', 'chat-en.').replace('.ko.md', '.md') for link in links if link != other])


if contract(pages[0]) != contract(pages[1]):
    raise SystemExit('Keep heading levels, code samples, images and links in sync in both languages.')
print('README links, images, samples and heading levels agree.')
