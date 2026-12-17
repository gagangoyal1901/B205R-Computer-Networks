"""Offline packet metadata summary using TShark. No payloads or credentials exported."""
import argparse
import collections
import csv
import hashlib
import ipaddress
import json
import shutil
import subprocess
from pathlib import Path

FIELDS=["frame.number","frame.time_epoch","frame.len","frame.protocols","ip.src","ip.dst","ipv6.src","ipv6.dst","tcp.srcport","tcp.dstport","udp.srcport","udp.dstport"]

def classify(value, networks):
    try:
        addr=ipaddress.ip_address(value)
        if addr.is_multicast or addr.is_unspecified or addr.is_loopback or addr.is_link_local:
            return "special"
        return "internal" if any(addr in n for n in networks if n.version==addr.version) else "external"
    except ValueError:
        return "non-IP"

def summarize(rows,networks):
    protocols=collections.Counter()
    directions=collections.Counter()
    endpoints=collections.Counter()
    flows=collections.Counter()
    minutes=collections.Counter()
    packets=total_bytes=0
    for row in rows:
        if len(row)!=len(FIELDS):
            continue
        number, ts, size, stack, v4s, v4d, v6s, v6d, tsrc, tdst, usrc, udst=row
        try:
            length=int(size)
            minute=int(float(ts))//60*60
        except (ValueError,OverflowError):
            continue
        packets+=1
        total_bytes+=length
        minutes[minute]+=1
        # A protocol is counted at most once per frame; totals can overlap.
        for layer in set(stack.split(":"))- {""}:
            protocols[layer]+=1
        src,dst=v4s or v6s,v4d or v6d
        if src and dst:
            direction=classify(src,networks)+" → "+classify(dst,networks)
            directions[direction]+=1
            endpoints.update([src,dst])
            transport="TCP" if tsrc else "UDP" if usrc else "other"
            flows[(src,dst,transport,tsrc or usrc,tdst or udst)]+=1
        else:
            directions["non-IP / unavailable"]+=1
    return {"packets":packets,"bytes":total_bytes,"protocols":protocols,"directions":directions,"endpoints":endpoints,"flows":flows,"minutes":minutes}

def write_csv(path,header,rows):
    with path.open("w",newline="",encoding="utf-8") as f:
        w=csv.writer(f); w.writerow(header); w.writerows(rows)

def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument("capture",type=Path)
    ap.add_argument("--internal",required=True,action="append",help="Actual internal subnet CIDR; repeat as needed")
    ap.add_argument("--out",type=Path,default=Path("wireshark/results"))
    ap.add_argument("--tshark",default="tshark")
    a=ap.parse_args()
    if not a.capture.is_file():
        ap.error("Capture file not found")
    if not shutil.which(a.tshark):
        ap.error("TShark not found; install Wireshark with TShark or supply its executable path")
    networks=[ipaddress.ip_network(n,strict=False) for n in a.internal]
    a.out.mkdir(parents=True,exist_ok=True)
    h=hashlib.sha256()
    with a.capture.open("rb") as f:
        for chunk in iter(lambda:f.read(1024*1024),b""):
            h.update(chunk)
    cmd=[a.tshark,"-n","-r",str(a.capture),"-T","fields","-E","separator=/t","-E","occurrence=f"]
    for field in FIELDS:
        cmd += ["-e",field]
    with (a.out/"tshark_stderr.log").open("w",encoding="utf-8") as err:
        with subprocess.Popen(cmd,stdout=subprocess.PIPE,stderr=err,text=True,encoding="utf-8",errors="replace") as proc:
            stats=summarize(csv.reader(proc.stdout,delimiter="\t"),networks)
            if proc.wait()!=0:
                raise SystemExit("TShark failed; inspect tshark_stderr.log")
    total=stats["packets"]
    write_csv(a.out/"protocols.csv",["protocol","packets","percent_of_frames"],[(k,v,round(100*v/total,2)) for k,v in stats["protocols"].most_common()] if total else [])
    write_csv(a.out/"directions.csv",["direction","packets"],stats["directions"].most_common())
    write_csv(a.out/"endpoints.csv",["address","endpoint_occurrences"],stats["endpoints"].most_common())
    write_csv(a.out/"flows.csv",["source","destination","transport","source_port","destination_port","packets"],[(*k,v) for k,v in stats["flows"].most_common()])
    write_csv(a.out/"traffic_per_minute.csv",["epoch_minute_utc","packets"],sorted(stats["minutes"].items()))
    meta={"capture":a.capture.name,"sha256":h.hexdigest(),"internal_networks":[str(n) for n in networks],"frames":total,"wire_bytes":stats["bytes"],"note":"Protocol counts overlap. Direction is inferred from supplied CIDRs; verify NAT and capture point."}
    (a.out/"summary.json").write_text(json.dumps(meta,indent=2),encoding="utf-8")
    lines=["# Capture metadata summary","","Frames: "+str(total),"","Wire bytes: "+str(stats["bytes"]),"","## Top protocol layers","","| Layer | Frames | Share |","|---|---:|---:|"]
    for k,v in stats["protocols"].most_common(15):
        lines.append(f"| {k} | {v} | {100*v/total:.1f}% |" if total else "")
    lines += ["","## Traffic directions","","| Direction | Frames |","|---|---:|"]
    lines += [f"| {k} | {v} |" for k,v in stats["directions"].most_common()]
    lines += ["","These are descriptive observations, not attack classifications. Verify traffic against authorized services, interfaces and capture position."]
    (a.out/"summary.md").write_text("\n".join(lines)+"\n",encoding="utf-8")
    print(json.dumps(meta,indent=2))

if __name__=="__main__":
    main()
