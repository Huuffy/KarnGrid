import json, os, sys, re, collections
root = sys.argv[1]; kevp = sys.argv[2]
VEND = {
 'Hikvision':['hikvision'],'Dahua':['dahua'],'Zyxel':['zyxel'],'D-Link':['d-link','dlink'],
 'TP-Link':['tp-link','tplink'],'Tenda':['tenda'],'Huawei':['huawei'],'Fortinet':['fortinet'],
 'Moxa':['moxa'],'Advantech':['advantech'],'Teltonika':['teltonika'],'Sungrow':['sungrow'],
 'Growatt':['growatt'],'SMA':['sma solar','sunny '],'Fronius':['fronius'],'SolarEdge':['solaredge'],
 'Enphase':['enphase'],'Solis/Ginlong':['ginlong','solis'],'Larsen & Toubro':['larsen','l&t'],
 'Secure Meters':['secure meters'],'Genus':['genus power'],'Landis+Gyr':['landis'],'Itron':['itron'],
 'Siemens':['siemens'],'Schneider':['schneider'],'Hitachi Energy/ABB':['hitachi energy','abb'],
 'GE':['general electric','ge vernova','ge grid','ge digital'],'SEL':['schweitzer'],
 'Sierra Wireless':['sierra wireless'],'Digi':['digi international'],'Netgear':['netgear'],
 'MikroTik':['mikrotik'],'Cisco':['cisco'],'Ivanti':['ivanti'],'Palo Alto':['palo alto'],
 'Hirschmann/Belden':['hirschmann','belden'],'Red Lion':['red lion'],'Milesight':['milesight'],
 'Axis':['axis communications'],'Ubiquiti':['ubiquiti'],'DrayTek':['draytek'],'Four-Faith':['four-faith'],
 'Optigo':['optigo'],'Wago':['wago'],'Phoenix Contact':['phoenix contact'],'ChargePoint/EV':['chargepoint','ev charg','evse','charging station'],
 'Unitronics':['unitronics'],'Hikvision-OEM':[],
}
def match(text):
    t=text.lower(); return [v for v,ks in VEND.items() if any(k in t for k in ks)]
csaf=collections.defaultdict(lambda:{'adv':0,'cves':set()})
yrs=collections.Counter(); kw=collections.Counter()
for dp,_,fs in os.walk(root):
    for f in fs:
        if not f.endswith('.json'): continue
        try: d=json.load(open(os.path.join(dp,f),encoding='utf-8'))
        except Exception: continue
        vendors=set()
        def walk(b):
            for br in b or []:
                if br.get('category')=='vendor': vendors.add(br.get('name',''))
                walk(br.get('branches'))
        walk(d.get('product_tree',{}).get('branches'))
        if 'document' not in d: continue
        title=d['document'].get('title','')
        hits=set(match(' '.join(vendors))) or set(match(title))
        cves={v.get('cve') for v in d.get('vulnerabilities',[]) if v.get('cve')}
        tl=(title+' '+' '.join(vendors)).lower()
        for k in ['inverter','meter','ev charger','charging','camera','router','gateway','rtu','iot','mqtt','dlms']:
            if k in tl: kw[k]+=1
        for h in hits:
            csaf[h]['adv']+=1; csaf[h]['cves']|=cves
kev=json.load(open(kevp,encoding='utf-8'))['vulnerabilities']
kv=collections.defaultdict(list)
for v in kev:
    for h in match(v['vendorProject']+' '+v['product']): kv[h].append(v['cveID'])
print('vendor | CSAF-OT advisories | CSAF CVEs | KEV CVEs')
for v in VEND:
    if csaf[v]['adv'] or kv[v]: print(f"{v} | {csaf[v]['adv']} | {len(csaf[v]['cves'])} | {len(kv[v])}")
print('KEV total',len(kev)); print('keyword advisories',dict(kw))
iotk=[v for v in kev if re.search(r'camera|router|nvr|dvr|iot|firmware|gateway|vpn|firewall|nas',(v['product']+v['vulnerabilityName']).lower())]
print('KEV edge/IoT-ish by product regex',len(iotk))
