import csv,sys,collections,re
rows=[r for r in csv.reader(l for l in open(sys.argv[1],encoding='utf-8',errors='replace') if not l.startswith('#'))]
print('total IN URLs',len(rows))
yr=collections.Counter(r[0][:4] for r in rows); print('by year',sorted(yr.items()))
st=collections.Counter(r[2] for r in rows); print('status',st)
asn=collections.Counter(r[6] for r in rows); print('top ASN',asn.most_common(8))
def fam(u):
    u=u.lower()
    if 'mozi' in u: return 'Mozi'
    if re.search(r'/(mips|mpsl|arm7?|arm5|arm6|x86|sh4|m68k|ppc|spc|i686|i\b|bins?\.sh|\.sh$)',u) or re.search(r'/(mips|arm|x86)\b',u): return 'Mirai/Gafgyt-style ELF'
    if re.search(r':\d+/[a-z]$',u): return 'Mozi-style /i /bin.sh on high port'
    return 'other'
f=collections.Counter(fam(r[1]) for r in rows); print('family heuristic',f)
f26=collections.Counter(fam(r[1]) for r in rows if r[0][:4] in('2025','2026')); print('2025-26 heuristic',f26)
on=[r for r in rows if r[2]=='online']; print('online now',len(on),collections.Counter(fam(r[1]) for r in on))
