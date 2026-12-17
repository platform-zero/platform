"""Offline comparison of pinned Trivy JSON reports, never an update or scan request.

Inputs come from the isolated build worker. A clear report is not an assertion
of safety: local binaries, plugins and site changes require separate coverage.
"""
from collections import Counter
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys

sys.path.insert(0,str(Path(__file__).resolve().parents[2]/'image/doctor'))
from inventory import PIN,checked,require,fingerprint
from history import unique

MAX_REPORT=64*1024**2


@dataclass(frozen=True)
class Assessment:
    image: str
    scanner: str
    database: str
    sbom: str
    direct: str
    reassessed: str
    feed_utc: int
    checked_utc: int
    refreshed: bool
    java_database: str | None = None
    java_metadata: str | None = None
    config: str | None = None

    def __post_init__(self):
        for key in ('image','scanner','database','sbom','direct','reassessed'):
            checked(PIN,getattr(self,key))
        require((self.java_metadata is None)==(self.java_database is None))
        for value in (self.java_metadata,self.java_database,self.config):
            if value is not None:
                checked(PIN,value)
        require(type(self.refreshed) is bool and type(self.feed_utc) is int and type(self.checked_utc) is int)
        require(10**9<=self.feed_utc<=self.checked_utc<10**10)


def pinned(path,pin):
    checked(PIN,pin)
    fd=os.open(Path(path),os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,'rb') as f:
        info=os.fstat(fd)
        require(stat.S_ISREG(info.st_mode) and 0<info.st_size<=MAX_REPORT)
        raw=f.read(MAX_REPORT+1)
    require(len(raw)==info.st_size and hashlib.sha256(raw).hexdigest()==pin)
    return json.loads(raw,object_pairs_hook=unique)


def fields(row,names):
    values=tuple(row.get(n,'') for n in names)
    require(all(type(v) is str and len(v)<=1024 for v in values))
    return values


def inventory(report):
    require(report.get('SchemaVersion')==2 and type(report.get('Results')) is list)
    packages=Counter()
    findings=Counter()
    os_info=report.get('Metadata',{}).get('OS') or {}
    distro=fields(os_info,('Family','Name'))
    for target in report['Results']:
        kind=fields(target,('Class','Type'))
        require(kind[0] in ('os-pkgs','lang-pkgs') and kind[1])
        target_packages=set()
        target_findings=set()
        for pkg in target.get('Packages') or []:
            identity=fields(pkg,('Name','Version','Release','EpochString','Arch','SrcName','SrcVersion','SrcRelease','FilePath'))
            require(identity[0])
            epochs=(pkg.get('Epoch',0),pkg.get('SrcEpoch',0))
            require(all(type(epoch) is int and epoch>=0 for epoch in epochs))
            # Trivy returns dpkg revision separately on direct scans, but
            # CycloneDX includes it in Version. Preserve epochs, binNMU and
            # source versions; do not collapse a distribution backport.
            if kind==('os-pkgs','debian') and identity[1] and identity[2]:
                identity=(identity[0],identity[1]+'-'+identity[2],'',*identity[3:])
            target_packages.add((kind,identity,epochs))
        for vuln in target.get('Vulnerabilities') or []:
            item=fields(vuln,('VulnerabilityID','PkgName','InstalledVersion','PkgPath','FixedVersion','Status','Severity'))
            require(all(item[:3]) and re.fullmatch('[A-Za-z0-9_.:-]{1,128}',item[0]))
            require(any(p[1][0]==item[1] for p in target_packages))
            target_findings.add((kind,item))
        packages.update(target_packages)
        findings.update(target_findings)
    return distro,packages,findings


def compare(binding,folder,now,*,distinct=None):
    require(type(now) is int and now>=binding.checked_utc)
    sbom=pinned(folder/'inventory.cdx.json',binding.sbom)
    require(sbom.get('bomFormat')=='CycloneDX' and isinstance(sbom.get('components'),list))
    raw=pinned(folder/'direct.json',binding.direct)
    if binding.config is not None:
        require(raw['Metadata']['ImageID']=='sha256:'+binding.config)
    direct=inventory(raw)
    del raw
    cached=inventory(pinned(folder/'reassessed.json',binding.reassessed))
    reasons=[]
    if binding.java_database is None:
        reasons.append('java-index-unbound')
    if not binding.refreshed:
        reasons.append('refresh-failed')
    if now-binding.checked_utc>3600:
        reasons.append('check-overdue')
    if now-binding.feed_utc>86400:
        reasons.append('feed-stale')
    if not sbom['components'] or not direct[1] or not cached[1]:
        reasons.append('missing-packages')
    if any(not identity[1] for _,identity,_ in direct[1]):
        reasons.append('unversioned-package')
    if not all(direct[0]):
        reasons.append('distribution-unknown')
    for key,a,b in zip(('distribution','packages','findings'),direct,cached,strict=True):
        if a!=b:
            reasons.append(key+'-differ')
    advisories={v[0] for _,v in direct[2]}
    if distinct is not None:
        distinct.update(advisories)
    return dict(schema=1,artifact=binding.image,assessment=fingerprint(vars(binding)),
                advisoryCount=len(advisories),occurrences=direct[2].total(),packages=direct[1].total(),
                gaps=reasons,agreement=direct==cached,eligibleForReview=not reasons,localChanges='not-assessed',
                unknownBinaries='not-assessed',updateAuthorized=False)
