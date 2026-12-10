from pathlib import Path
import sys, re, copy, xml.etree.ElementTree as ET
sys.path.insert(0,r'C:\Users\User\.codex\skills\packet-tracer-pkt-format\src')
from pkt_core import decode, encode_bytes
BASE=Path(r'D:\BSU\КС'); OUT=BASE/'Готовые_работы'
def put(e,path,text):
    n=e.find(path)
    if n is None:
        parts=path.split('/'); n=e
        for part in parts:
            ch=n.find(part)
            if ch is None: ch=ET.SubElement(n,part)
            n=ch
    n.text=text
def save(root,path,fmt):
    # Packet Tracer 6.2's old reader relies on lexical details in embedded data.
    # Keep every untouched source byte and replace only changed leaf contents.
    global original_root, original_text
    changes=[]
    def walk(old,new):
        if len(old)==0 and len(new)==0:
            if old.text!=new.text:
                changes.append((old,new))
        elif len(old)!=len(new):
            changes.append((old,new))
        else:
            for a,b in zip(old,new):walk(a,b)
    walk(original_root,root)
    # Locate elements in original XML by their exact tree path using a lexical scan.
    tokens=list(re.finditer(r'<(/?)([A-Za-z_][\w:.-]*)(?:\s[^<>]*?)?\s*(/?)>',original_text))
    stack=[]; spans={}; iterator=iter(original_root.iter()); current=next(iterator)
    for token in tokens:
        closing,tag,selfclose=token.groups()
        if closing:
            node,start=stack.pop();spans[id(node)]=(start,token.end())
        else:
            node=current
            current=next(iterator,None)
            if selfclose:spans[id(node)]=(token.start(),token.end())
            else:stack.append((node,token.start()))
    data=original_text
    for old,new in sorted(changes,key=lambda pair:spans[id(pair[0])][0],reverse=True):
        a,b=spans[id(old)]; replacement=ET.tostring(new,encoding='unicode',short_empty_elements=False).rstrip()
        data=data[:a]+replacement+data[b:]
    data=data.encode('utf-8')
    path.write_bytes(encode_bytes(data,fmt)); assert decode(path).xml==data
    path.with_suffix('.xml').name
for num in (3,6):
 for model in (1,2,3):
    source=next(BASE.glob(f'*Лаб{num:02d}*модель{model}.pkt'))
    container=decode(source); text=container.xml.decode('utf-8')
    if num==3: text=text.replace('170.96.0.','176.141.64.')
    else:
        text=re.sub(r'189\.102\.(\d+)\.(\d+)',lambda m:'176.241.64.'+m[2],text)
        text=text.replace('255.255.0.0','255.255.255.0').replace('pool_50','pool_43')
        text=text.replace('Babko.FPMI.by','Koshel.FPMI.by').replace('Viduk.FPMI.by','Koshel.FPMI.by')
    original_text=container.xml.decode('utf-8');original_root=ET.fromstring(original_text)
    root=ET.fromstring(text)
    devices=root.findall('./NETWORK/DEVICES/DEVICE')
    if num==6:
        for d in devices:
            e=d.find('ENGINE'); put(e,'POWER','true')
            if e.find('TYPE').get('model')=='PC-PT':
                idx=int(re.search(r'\d+',e.findtext('NAME')).group())
                host=(128+idx) if model==3 else (130 if model==2 and idx==6 else 3+idx)
                dns='176.241.64.129' if model==2 and idx==6 else '176.241.64.2'
                for port in e.findall('.//PORT'):
                    for tag,value in [('IP',f'176.241.64.{host}'),('SUBNET','255.255.255.0'),('PORT_GATEWAY','176.241.64.1'),('PORT_DNS',dns)]: put(port,tag,value)
                    put(port,'PORT_DHCP_ENABLE','true')
                put(e,'GATEWAY','176.241.64.1'); put(e,'DNS_CLIENT/SERVER_IP',dns)
                entry=e.find('DHCP_CLIENT/PORT_DATA_MAP')
                if entry is not None:
                    entry.clear(); en=ET.SubElement(entry,'PORT_DATA_ENTRY'); ET.SubElement(en,'PORT').text='FastEthernet0'
            elif e.find('TYPE').get('model')=='Server-PT':
                second=e.findtext('NAME')=='Server1'
                ip='176.241.64.129' if second else '176.241.64.2'
                for port in e.findall('.//PORT'):
                    if port.find('IP') is not None:
                        for k,v in [('IP',ip),('SUBNET','255.255.255.0'),('PORT_GATEWAY','176.241.64.1'),('PORT_DNS',ip),('PORT_DHCP_ENABLE','false')]: put(port,k,v)
                put(e,'GATEWAY','176.241.64.1');put(e,'DNS_CLIENT/SERVER_IP',ip)
                for pool in e.findall('.//DHCP_SERVERS//POOL'):
                    for k,v in [('NAME','pool_43_B' if second else 'pool_43_A'),('NETWORK','176.241.64.0'),('MASK','255.255.255.0'),('DEFAULT_ROUTER','176.241.64.1'),('START_IP','176.241.64.130' if second else '176.241.64.3'),('END_IP','176.241.64.254' if second else '176.241.64.128'),('DNS_SERVER',ip),('MAX_USERS','125' if second else '126'),('DOMAIN_NAME','Koshel.FPMI.by')]:put(pool,k,v)
                    leases=pool.find('DHCP_POOL_LEASES')
                    if leases is None:leases=ET.SubElement(pool,'DHCP_POOL_LEASES')
                    leases.clear()
                    for client in devices:
                        if client.find('ENGINE/TYPE').get('model')!='PC-PT':continue
                        idx=int(re.search(r'\d+',client.findtext('ENGINE/NAME')).group())
                        if (idx==6)!=second:continue
                        lease=ET.SubElement(leases,'DHCP_POOL_LEASE')
                        mac=client.findtext('.//PORT/MACADDRESS')
                        for k,v in [('IP_ADDRESS',f'176.241.64.{130 if second else 3+idx}'),('MAC_ADDRESS',mac),('HOST_PORT','FastEthernet0'),('LEASE_TIME','86400000'),('CLIENT_ID',mac)]:ET.SubElement(lease,k).text=v
                for enabled in e.findall('.//DHCP_SERVERS//DHCP_SERVER/ENABLED'):enabled.text='1'
            if model==3 and e.find('TYPE').get('model')=='2811':
                put(e,'NAME','R1_Koshel');put(e,'SYS_NAME','R1_Koshel')
                lines=['!', 'version 12.4','hostname R1_Koshel','service dhcp','ip dhcp excluded-address 176.241.64.1 176.241.64.127','ip dhcp pool pool_43',' network 176.241.64.0 255.255.255.0',' default-router 176.241.64.1',' dns-server 176.241.64.2',' domain-name Koshel.FPMI.by','!','ip domain-name Koshel.FPMI.by','interface FastEthernet0/0',' ip address 176.241.64.1 255.255.255.0',' duplex auto',' speed auto',' no shutdown','interface FastEthernet0/1',' no ip address',' shutdown','line con 0','line vty 0 4',' login','end']
                for tag in ['RUNNINGCONFIG','STARTUPCONFIG']:
                    cfg=e.find(tag);cfg.clear()
                    for line in lines:ET.SubElement(cfg,'LINE').text=line
        if model==3:
            for n in root.findall('.//NOTE/TEXT'): n.text='R1_Koshel Fa0/0: 176.241.64.1/24'
        if model==2:
            # Keep all hosts and labels well inside the logical workspace.
            positions={'Server0':(300,160),'Server1':(620,160),'Hub0':(460,340),'PC0':(100,530),'PC1':(240,530),'PC2':(380,530),'PC3':(520,530),'PC4':(660,530),'PC5':(800,530),'PC6':(900,340)}
            for d in devices:
                x,y=positions[d.findtext('ENGINE/NAME')];put(d,'WORKSPACE/LOGICAL/X',str(x));put(d,'WORKSPACE/LOGICAL/Y',str(y))
    target=OUT/f'Лаб{num:02d}_вариант{8 if num==3 else 43}'
    target.mkdir(exist_ok=True)
    path=target/f'12_Лаб{num:02d}_Koshel_модель{model}.pkt'
    save(root,path,container.format_name)
    (BASE/'work'/f'new{num}m{model}.xml').write_bytes(ET.tostring(root,encoding='utf-8'))
    print(path)
