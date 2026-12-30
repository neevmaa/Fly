#!/usr/bin/env python3
"""Prepare a release queue from an already signed update, without publishing."""
import argparse
import json
import pathlib
from fly_publish import verify_index, sha, file_sha, require

def main():
    p=argparse.ArgumentParser()
    for name in ("prior-index","next-index","previous-source","patch","notes","out"):
        p.add_argument("--"+name,type=pathlib.Path,required=True)
    p.add_argument("--channel",choices=["maintenance","stable"],default="maintenance")
    a=p.parse_args()
    old_bytes=a.prior_index.read_bytes()
    new_bytes=a.next_index.read_bytes()
    old=verify_index(old_bytes)
    new=verify_index(new_bytes)
    require(new["base"]==old["base"] and new["updates"][:-1]==old["updates"],"Index must append exactly one record")
    record=new["updates"][-1]
    require(record["size"]==a.patch.stat().st_size and record["sha256"]==file_sha(a.patch),"Patch does not match signed record")
    target=a.out.resolve()/"release-queue"
    pieces=target/"pieces"
    pieces.mkdir(parents=True,exist_ok=True)
    parts=[]
    with a.patch.open("rb") as f:
        n=0
        while block:=f.read(512*1024):
            name=f"{record['sha256']}-{n:04d}.part"
            (pieces/name).write_bytes(block)
            parts.append("release-queue/pieces/"+name)
            n+=1
    request={"mode":"publish","channel":a.channel,"previousIndexSHA256":sha(old_bytes),
             "nextIndex":json.loads(new_bytes),"baseSourceSHA256":file_sha(a.previous_source),
             "baseSourceSize":a.previous_source.stat().st_size,"patchParts":parts,
             "releaseNotes":a.notes.read_text()}
    (target/"request.json").write_text(json.dumps(request,indent=2)+"\n")
    print(f"Prepared {record['version']} ({a.channel}), {len(parts)} patch parts. No publication performed.")

if __name__=="__main__":main()
