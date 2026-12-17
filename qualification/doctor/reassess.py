"""Summarize a private offline scan series against separately pinned expectations.

A reviewed assessment manifest binds both the expected artifact bytes and the
worker outputs. This is not a signature check or a release-admission command.
"""
import argparse
import json
from pathlib import Path
import re
import sys
import time

sys.path.insert(0,str(Path(__file__).resolve().parent))
from exposure import Assessment,compare,pinned,require


def summarize(expected,folder,now):
    require(type(expected) is dict and 0<len(expected)<=512)
    rows={}
    distinct=set()
    assessed=set()
    occurrences=0
    for target,params in sorted(expected.items()):
        require(re.fullmatch(r'(?:services|workplace|[a-z0-9][a-z0-9-]{0,63}\.oci)',target))
        try:
            require((folder/target).resolve(strict=True)==folder/target)
            binding=Assessment(**params)
            result=compare(binding,folder/target,now,distinct=distinct)
            rows[target]=result
            if binding.image not in assessed:
                occurrences+=result['occurrences']
                assessed.add(binding.image)
        except (OSError,ValueError,TypeError,KeyError,AttributeError,RecursionError):
            rows[target]={'gaps':['assessment-unavailable'],'eligibleForReview':False}
    return dict(schema=1,targets=rows,distinctArtifacts=len(assessed),
                distinctAdvisories=len(distinct),artifactOccurrences=occurrences,
                incomplete=[name for name,r in rows.items() if not r['eligibleForReview']],
                siteChanges='not-assessed',releaseCredit=False)


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('folder',type=Path)
    parser.add_argument('expectations',type=Path)
    parser.add_argument('--sha256',required=True)
    args=parser.parse_args()
    summary=summarize(pinned(args.expectations,args.sha256),args.folder.resolve(strict=True),int(time.time()))
    print(json.dumps(summary,sort_keys=True))
    sys.exit(1 if summary['incomplete'] else 0)
