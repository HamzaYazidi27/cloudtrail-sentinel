"""Courbes précision-rappel obtenues des scores continus, sans dépendance graphique."""
import json,sys
from pathlib import Path
folder=Path(sys.argv[1]) if len(sys.argv)>1 else Path('evidence/recette')
data=json.loads((folder/'evaluation.json').read_text())
fmt=lambda n:f'{n:.3f}'.replace('.',',')
for scope,title in [('full','Tous les événements'),('management','Management uniquement')]:
    results=data[scope]
    svg=['<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1000 546" width="1000" height="546" font-family="Helvetica,Arial,sans-serif" fill="#20333f">',
        '<rect width="1000" height="546" rx="16" fill="#f5f9fb"/>',
        '<text x="46" y="42" fill="#007a78" font-size="14" font-weight="bold" letter-spacing="2">CLOUDTRAIL SENTINEL   /   TESTON</text>',
        f'<text x="46" y="85" font-size="28" font-weight="bold">{title} · {results["eligible_windows"]} fenêtres</text>',
        '<text x="50" y="119" font-size="15">Précision</text>']
    for i in range(6):
        x=94+i*112
        y=456-i*64
        svg.append(f'<path d="M94 {y}h560 M{x} 136v320" fill="none" stroke="#ccd9df"/><text x="76" y="{y+4}" text-anchor="end">{20*i} %</text><text x="{x}" y="481" text-anchor="middle">{20*i} %</text>')
    for index,(key,label,c) in enumerate([('rules','Règles','#7067b7'),('volume','Volume','#057d68'),('rf','Random Forest','#0067ba'),('iforest','Isolation Forest','#cc5906'),('hybrid','Combinaison','#bd2963')]):
        m=results['windows'][key]
        poly=' '.join(f'{94+r*560:.2f},{456-p*320:.2f}' for r,p in m['curve'])
        y=185+index*51
        svg.append(f'<polyline fill="none" points="{poly}" stroke="{c}" stroke-width="2.5" stroke-linejoin="round" opacity="0.86"/><path d="M710 {y}h24" stroke="{c}" stroke-width="4"/><text x="746" y="{y+5}">{label}</text><text x="947" y="{y+5}" text-anchor="end">{fmt(m["AP"])}</text>')
    y=456-320*m['prevalence']
    svg.append(f'<text x="947" y="142" font-weight="bold" text-anchor="end">AP</text><path d="M94 {y}h560" stroke="#677b87" stroke-width="2" stroke-dasharray="4 5"/><text x="710" y="453">Prévalence · {fmt(m["prevalence"]*100)} %</text><text x="373" y="510" text-anchor="middle">Rappel</text><text x="710" y="491" font-size="14">Jusqu’à 100 points par courbe</text></svg>')
    (folder/('courbes-'+scope+'.svg')).write_text('\n'.join(svg))
