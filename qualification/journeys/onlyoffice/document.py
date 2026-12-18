"""Generate a tiny synthetic OOXML file, or read its paragraph text."""
import io
import sys
import zipfile
from xml.etree import ElementTree as ET

W = 'http://schemas.openxmlformats.org/wordprocessingml/2006/main'
if sys.argv[1] == 'create':
    root = ET.Element(f'{{{W}}}document'); body = ET.SubElement(root, f'{{{W}}}body')
    p = ET.SubElement(body, f'{{{W}}}p'); r = ET.SubElement(p, f'{{{W}}}r'); ET.SubElement(r, f'{{{W}}}t').text = sys.argv[2]
    out = io.BytesIO()
    with zipfile.ZipFile(out, 'w', zipfile.ZIP_DEFLATED) as z:
        z.writestr('[Content_Types].xml', '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/></Types>')
        z.writestr('_rels/.rels', '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/></Relationships>')
        z.writestr('word/document.xml', ET.tostring(root, encoding='utf-8'))
    sys.stdout.buffer.write(out.getvalue())
else:
    with zipfile.ZipFile(sys.argv[2]) as z:
        parts = [item for item in z.infolist() if item.filename == 'word/document.xml']
        if len(parts) != 1 or not 0 < parts[0].file_size <= 4 * 1024**2:
            raise ValueError('unexpected document size or membership')
        raw = z.read(parts[0])
        if b'<!DOCTYPE' in raw or b'<!ENTITY' in raw:
            raise ValueError('unexpected document declarations')
        xml = ET.fromstring(raw)
    print('\n'.join(''.join(t.text or '' for t in p.iter(f'{{{W}}}t')) for p in xml.iter(f'{{{W}}}p')))
