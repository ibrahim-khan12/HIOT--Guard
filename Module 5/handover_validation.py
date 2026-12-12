"""Record an ordinary address handover on an isolated three-node Ethernet LAN."""
import argparse
import json
import socket
import time
import urllib.parse
import urllib.request
from pathlib import Path
from gns3 import GNS3
from replay import run


def record(server,folder,tshark):
    folder.mkdir(parents=True,exist_ok=False)
    lab=GNS3(server, folder)
    project=lab.api("/projects",{"name":"Module 5 address handover "+time.strftime("%Y%m%d-%H%M%S")})
    base="/projects/"+project["project_id"]
    (folder/"project.json").write_text(json.dumps({"project_id":project["project_id"]}))
    def api(path,data=None):
        return lab.api(base+path,data)
    def console(node,command):
        with socket.create_connection((urllib.parse.urlparse(server).hostname,node["console"]),timeout=3) as s:
            s.settimeout(.3)
            s.sendall((command+"\r\n").encode())
            time.sleep(1.2)
            out=bytearray()
            while True:
                try:
                    part=s.recv(4096)
                    if not part:break
                    out.extend(part)
                except socket.timeout:break
        return out.decode(errors="replace")
    try:
        switch=api("/nodes",{"compute_id":"local","node_type":"ethernet_switch","name":"handover-switch"})
        nodes={};links={}
        for port,name in enumerate(("observer","original","replacement")):
            n=api("/nodes",{"compute_id":"local","node_type":"vpcs","name":name})
            nodes[name]=n
            link=api("/links",{"nodes":[{"node_id":switch["node_id"],"adapter_number":0,"port_number":port},
                        {"node_id":n["node_id"],"adapter_number":0,"port_number":0}]})
            links[name]=link["link_id"]
        link="/links/"+links["observer"]
        api(link+"/start_capture",{"capture_file_name":"handover.pcap","data_link_type":"DLT_EN10MB"})
        receipts=[]
        for role in ("observer","original","replacement"):
            node=nodes[role]
            api("/nodes/"+node["node_id"]+"/start",{})
            current=api("/nodes/"+node["node_id"])
            address="192.0.2.10" if role=="observer" else "192.0.2.20"
            time.sleep(.6)
            if role=="replacement":start=time.time()
            receipts.append(console(current,"ip "+address+"/24"))
            if role!="observer":
                receipts.append(console(current,"ping 192.0.2.10 -c 2"))
                time.sleep(1)
                if role=="original":
                    api("/nodes/"+node["node_id"]+"/stop",{})
        end=time.time()
        console(current,"ping 192.0.2.10 -c 1")
        api(link+"/stop_capture",{})
        pcap=folder/"traffic.pcap"
        url=server+"/v2"+base+"/files/project-files/captures/handover.pcap"
        with urllib.request.urlopen(url,timeout=10) as source:pcap.write_bytes(source.read())
        config=json.loads(Path(__file__).with_name("development.json").read_text())
        report=run(pcap,config,"handover-lab",tshark)
        # Use capture-clock corroboration from the independent ICMP replies
        # and ARP packets, since VM and controller clocks can differ.
        import subprocess
        frames=subprocess.check_output([tshark,"-n","-r",str(pcap),"-Y",
            "arp.src.proto_ipv4 == 192.0.2.20","-T","fields","-e","frame.time_epoch","-e","arp.src.hw_mac"],
            text=True).splitlines()
        claims=[f.split() for f in frames]
        macs=list(dict.fromkeys(mac for t,mac in claims))
        if len(macs)!=2:raise ValueError("Capture did not corroborate two successive owners")
        onset=min(float(t) for t,m in claims if m==macs[1])
        truth=dict(schema="hiot.reviewed-intervals.v1",segment="handover-lab",capture_sha256=report["capture"]["sha256"],
            controller_interval=[start,end],macs=macs,receipts=receipts,
            intervals=[dict(state="episode",detector="arp",source=address,target=address,vlan="",
                start=onset,end=float(report["capture"]["last_epoch"]))])
        (folder/"replay.json").write_text(json.dumps(report))
        (folder/"review.json").write_text(json.dumps(truth))
    finally:
        api("/close",{})


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("server");p.add_argument("folder",type=Path);p.add_argument("--tshark",required=True)
    a=p.parse_args();record(a.server,a.folder,a.tshark)
