"""
IDS Dashboard v3.1 — Dark purple cybersecurity theme + light mode toggle.
All fillcolors use proper rgba() format.
"""

import os, time, json
import psycopg2
import pandas as pd
import plotly.graph_objects as go
import streamlit as st
from datetime import datetime
from dotenv import load_dotenv

load_dotenv()

st.set_page_config(page_title="IDS — Threat Monitor", page_icon="🛡",
                   layout="wide", initial_sidebar_state="expanded")

# ─── Theme helper ─────────────────────────────────────────────────────────────
def hex_to_rgba(h, a=1.0):
    h = h.lstrip('#')
    r,g,b = int(h[0:2],16), int(h[2:4],16), int(h[4:6],16)
    return f'rgba({r},{g},{b},{a})'

DARK = dict(
    bg='#08020F', bg2='#0D0418', bg3='#0A0318',
    border='#1A0830', border2='#2A1040',
    text='#C8A8E8', text2='#6A4080', text3='#3A1555',
    accent='#9B30FF', accent2='#00D4FF',
    grid='#1A0830', plot_bg='rgba(0,0,0,0)',
    kpi_bg='#0D0418',
    logo_grad='linear-gradient(90deg,#9B30FF,#00D4FF)',
    sidebar_bg='linear-gradient(180deg,#0D0418 0%,#080210 100%)',
)
LIGHT = dict(
    bg='#F0EAF8', bg2='#FAF6FF', bg3='#F5EEF8',
    border='#D4B8E8', border2='#C090D8',
    text='#2A0A50', text2='#7040A0', text3='#A080C0',
    accent='#7B10DF', accent2='#0090C0',
    grid='#E0D0F0', plot_bg='rgba(0,0,0,0)',
    kpi_bg='#FAF6FF',
    logo_grad='linear-gradient(90deg,#7B10DF,#0090C0)',
    sidebar_bg='linear-gradient(180deg,#F0E8FA 0%,#EAE0F5 100%)',
)

def T():
    return LIGHT if st.session_state.get('light') else DARK

# ─── CSS ──────────────────────────────────────────────────────────────────────
def inject_css():
    t = T()
    st.markdown(f"""
<style>
@import url('https://fonts.googleapis.com/css2?family=Orbitron:wght@400;500;700;900&family=Share+Tech+Mono&display=swap');

html, body, [class*="css"] {{
    font-family: 'Share Tech Mono', monospace;
    background: {t['bg']} !important;
    color: {t['text']};
}}
#MainMenu, footer, header {{ visibility: hidden; }}
.block-container {{ padding: 1.2rem 1.8rem 2rem; max-width: 100%; }}
.stApp {{ background: {t['bg']} !important; }}

section[data-testid="stSidebar"] {{
    background: {t['sidebar_bg']} !important;
    border-right: 1px solid {t['border']} !important;
}}
section[data-testid="stSidebar"] * {{ color: {t['text']} !important; }}
section[data-testid="stSidebar"] .stButton>button {{
    border-color: {t['border2']} !important;
    color: {t['text']} !important;
    background: transparent !important;
}}
section[data-testid="stSidebar"] .stButton>button:hover {{
    border-color: {t['accent']} !important;
    color: {t['accent']} !important;
    box-shadow: 0 0 12px {hex_to_rgba(t['accent'],0.3)} !important;
}}

.hdr {{
    display: flex; align-items: flex-start;
    justify-content: space-between;
    margin-bottom: 1.4rem; padding-bottom: 1rem;
    border-bottom: 1px solid {t['border']};
}}
.hdr-logo {{
    font-family: 'Orbitron', sans-serif;
    font-size: 1.75rem; font-weight: 900;
    letter-spacing: 0.12em;
    background: {t['logo_grad']};
    -webkit-background-clip: text; -webkit-text-fill-color: transparent;
    background-clip: text; margin-bottom: 0.15rem;
}}
.hdr-sub {{
    font-size: 0.62rem; letter-spacing: 0.3em;
    color: {t['text3']}; text-transform: uppercase;
}}
.hdr-date {{
    font-family: 'Orbitron', sans-serif; font-size: 0.75rem;
    color: {t['text2']}; letter-spacing: 0.1em; text-align:right;
}}
.hdr-time {{
    font-family: 'Orbitron', sans-serif; font-size: 1.4rem;
    font-weight: 700; color: {t['accent']};
    text-shadow: 0 0 15px {hex_to_rgba(t['accent'],0.5)};
    letter-spacing: 0.1em; text-align:right;
}}
.live-pill {{
    display: inline-flex; align-items: center; gap: 6px;
    background: {hex_to_rgba('#00FF64',0.08)};
    border: 1px solid {hex_to_rgba('#00FF64',0.25)};
    border-radius: 20px; padding: 3px 10px;
    font-size: 0.6rem; letter-spacing: 0.2em; color: #00C850;
    margin-top: 0.5rem;
}}
.live-dot {{
    width:6px; height:6px; border-radius:50%;
    background:#00C850; box-shadow:0 0 6px #00C850;
    animation: blink 1.4s infinite;
}}
@keyframes blink {{ 0%,100%{{opacity:1}} 50%{{opacity:0.2}} }}

.kpi-strip {{
    display: grid; grid-template-columns: repeat(5,1fr);
    gap: 1px; background: {t['border']};
    border: 1px solid {t['border']}; border-radius: 6px;
    overflow: hidden; margin-bottom: 1.4rem;
}}
.kpi {{ background:{t['kpi_bg']}; padding:1rem 1.2rem 0.9rem; position:relative; overflow:hidden; }}
.kpi::before {{ content:''; position:absolute; top:0;left:0;right:0; height:2px; background:var(--kc); }}
.kpi::after  {{ content:''; position:absolute; bottom:0;left:0;right:0; height:1px; background:var(--kc); opacity:0.25; }}
.kpi-lbl {{ font-size:0.55rem; letter-spacing:0.25em; color:{t['text3']}; text-transform:uppercase; margin-bottom:0.5rem; }}
.kpi-val {{
    font-family:'Orbitron',sans-serif; font-size:1.9rem; font-weight:700;
    color:{t['text']}; line-height:1; text-shadow:0 0 20px var(--kc);
}}
.kpi-sub {{ font-size:0.58rem; margin-top:0.35rem; color:var(--kc); opacity:0.8; letter-spacing:0.1em; }}
.kpi.k1{{--kc:#FF3B6B}} .kpi.k2{{--kc:#FF8C00}}
.kpi.k3{{--kc:#9B30FF}} .kpi.k4{{--kc:#00D4FF}} .kpi.k5{{--kc:#00C850}}

.sec {{
    font-family:'Orbitron',sans-serif; font-size:0.6rem;
    letter-spacing:0.35em; color:{t['text3']}; text-transform:uppercase;
    border-bottom:1px solid {t['border']}; padding-bottom:0.45rem; margin:1.4rem 0 0.9rem;
}}

.feed-wrap {{ background:{t['bg3']}; border:1px solid {t['border']}; border-radius:6px; overflow:hidden; }}
.feed-head, .feed-row {{
    display:grid;
    grid-template-columns:65px 120px 125px 125px 52px 130px 85px 70px;
    padding:0.45rem 0.8rem; gap:0; font-size:0.68rem;
}}
.feed-head {{
    font-size:0.54rem; letter-spacing:0.18em; color:{t['text3']};
    text-transform:uppercase; background:{t['bg2']};
    border-bottom:1px solid {t['border']};
}}
.feed-scroll {{ max-height:340px; overflow-y:auto; }}
.feed-scroll::-webkit-scrollbar {{ width:3px; }}
.feed-scroll::-webkit-scrollbar-track {{ background:{t['bg']}; }}
.feed-scroll::-webkit-scrollbar-thumb {{ background:{t['border2']}; border-radius:2px; }}
.feed-row {{ border-bottom:1px solid {t['border']}; transition:background 0.12s; }}
.feed-row:hover {{ background:{t['bg2']}; }}

.bdg {{
    display:inline-block; padding:1px 7px; border-radius:3px;
    font-size:0.58rem; letter-spacing:0.08em; text-transform:uppercase; font-weight:600;
}}
.b-sqli{{background:#1F0010;color:#FF3B6B;border:1px solid #FF3B6B33}}
.b-xss {{background:#1F0F00;color:#FF8C00;border:1px solid #FF8C0033}}
.b-lfi {{background:#001F10;color:#00C850;border:1px solid #00C85033}}
.b-zero{{background:#1A001F;color:#DA70FF;border:1px solid #DA70FF33}}
.b-anom{{background:#08001F;color:#9B30FF;border:1px solid #9B30FF33}}
.b-beh {{background:#001520;color:#00D4FF;border:1px solid #00D4FF33}}

.sbar-wrap{{display:flex;align-items:center;gap:5px}}
.sbar{{height:2px;border-radius:2px;min-width:2px}}

.stButton>button {{
    background:transparent; border:1px solid {t['border2']};
    color:{t['text']}; font-family:'Share Tech Mono',monospace;
    font-size:0.7rem; letter-spacing:0.1em; border-radius:3px; transition:all 0.2s;
}}
.stButton>button:hover {{
    border-color:{t['accent']}; color:{t['accent']};
    box-shadow:0 0 12px {hex_to_rgba(t['accent'],0.25)};
}}
.stTextInput input, .stNumberInput input {{
    background:{t['bg2']} !important; border:1px solid {t['border2']} !important;
    color:{t['text']} !important; font-family:'Share Tech Mono',monospace !important;
    font-size:0.72rem !important; border-radius:3px !important;
}}
hr {{ border-color:{t['border']} !important; }}
.streamlit-expanderHeader {{
    background:{t['bg2']} !important; border:1px solid {t['border']} !important;
    color:{t['text3']} !important; font-size:0.7rem !important;
    letter-spacing:0.1em !important;
}}
div[data-testid="stExpander"] {{
    border:1px solid {t['border']} !important;
    border-radius:4px !important;
    background:{t['bg2']} !important;
}}
</style>""", unsafe_allow_html=True)

# ─── Attack colors ────────────────────────────────────────────────────────────
AC = {
    'sqli':'#FF3B6B', 'xss':'#FF8C00', 'lfi':'#00C850',
    'zero_day':'#DA70FF', 'potential_zero_day':'#DA70FF',
    'ml_anomaly':'#9B30FF', 'behaviour_anomaly':'#00D4FF',
    'behavior_anomaly':'#00D4FF', 'privilege_escalation':'#FF6B00',
    'anomaly':'#7B50FF',
}

def ac(typ):
    typ = (typ or '').lower()
    for k,v in AC.items():
        if k in typ: return v
    return '#9B30FF'

def badge(typ):
    t=str(typ); tl=t.lower()
    c='anom'
    if 'sqli' in tl:    c='sqli'
    elif 'xss' in tl:   c='xss'
    elif 'lfi' in tl:   c='lfi'
    elif 'zero' in tl:  c='zero'
    elif 'behav' in tl: c='beh'
    return f'<span class="bdg b-{c}">{t.upper()}</span>'

# ─── Chart layout factory ─────────────────────────────────────────────────────
def layout(title='', h=260):
    t = T()
    return dict(
        plot_bgcolor=t['plot_bg'], paper_bgcolor=t['plot_bg'],
        font=dict(family='Share Tech Mono', color=t['text2'], size=10),
        title=dict(text=title, font=dict(family='Orbitron', color=t['text'], size=11), x=0.01),
        xaxis=dict(gridcolor=t['grid'], linecolor=t['grid'],
                   tickcolor=t['text3'], tickfont=dict(size=9, color=t['text2'])),
        yaxis=dict(gridcolor=t['grid'], linecolor=t['grid'],
                   tickcolor=t['text3'], tickfont=dict(size=9, color=t['text2'])),
        showlegend=False,
        margin=dict(l=8,r=8,t=36,b=8),
        height=h,
    )

# ─── DB ───────────────────────────────────────────────────────────────────────
@st.cache_resource
def db():
    return psycopg2.connect(
        host=os.getenv('DB_HOST','localhost'), dbname=os.getenv('DB_NAME','ids_db'),
        user=os.getenv('DB_USER'), password=os.getenv('DB_PASS'))

def qry(sql, p=None):
    try:
        c=db()
        with c.cursor() as cur: cur.execute(sql,p or []); return cur.fetchall()
    except psycopg2.OperationalError:
        db.clear(); return []

def exe(sql, p=None):
    c=db()
    try:
        with c.cursor() as cur: cur.execute(sql,p or [])
        c.commit(); return True
    except Exception as e:
        c.rollback(); st.error(str(e)); return False

COLS=['id','ts','src','dst','proto','type','score','zd','mit','raw']

def get_alerts(limit=200, mit=None, zd=False, typ=None, minscore=0.0):
    w,p=['1=1'],[]
    if mit is not None: w.append('mitigated=%s'); p.append(mit)
    if zd: w.append('is_zero_day=TRUE')
    if typ and typ!='ALL': w.append('attack_type ILIKE %s'); p.append(f'%{typ}%')
    if minscore>0: w.append('score>=%s'); p.append(minscore)
    p.append(limit)
    rows=qry(f"""SELECT id,timestamp,src_ip::text,dest_ip::text,proto,
               attack_type,score,is_zero_day,mitigated,details::text
               FROM alerts WHERE {' AND '.join(w)}
               ORDER BY timestamp DESC LIMIT %s""",p)
    if not rows: return pd.DataFrame(columns=COLS)
    return pd.DataFrame(rows,columns=COLS)

def get_stats():
    r=qry("""SELECT COUNT(*),
        COUNT(*) FILTER(WHERE NOT mitigated),
        COUNT(*) FILTER(WHERE is_zero_day),
        MAX(timestamp),
        COUNT(*) FILTER(WHERE timestamp>NOW()-INTERVAL '1 hour'),
        COUNT(*) FILTER(WHERE timestamp>NOW()-INTERVAL '5 minutes')
        FROM alerts""")
    if not r: return dict(tot=0,unmit=0,zd=0,last=None,h1=0,m5=0)
    x=r[0]; return dict(tot=x[0],unmit=x[1],zd=x[2],last=x[3],h1=x[4],m5=x[5])

def get_types():
    r=qry("SELECT DISTINCT attack_type FROM alerts ORDER BY 1")
    return ['ALL']+[x[0] for x in r if x[0]]

def get_timeline():
    r=qry("""SELECT date_trunc('minute',timestamp),attack_type,COUNT(*)
             FROM alerts WHERE timestamp>NOW()-INTERVAL '2 hours'
             GROUP BY 1,2 ORDER BY 1""")
    if not r: return pd.DataFrame()
    return pd.DataFrame(r,columns=['t','type','n'])

def get_ips():
    r=qry("""SELECT src_ip::text,COUNT(*),MAX(score),MAX(attack_type)
             FROM alerts GROUP BY src_ip ORDER BY 2 DESC LIMIT 12""")
    if not r: return pd.DataFrame()
    return pd.DataFrame(r,columns=['ip','n','sc','type'])

# ─── Auth ─────────────────────────────────────────────────────────────────────
CREDS={os.getenv('DASHBOARD_USER','admin'): os.getenv('DASHBOARD_PASS')}

def require_auth():
    if st.session_state.get('ok'): return True
    t=T()
    st.markdown(f"""
    <div style="max-width:360px;margin:12vh auto;background:{t['bg2']};
         border:1px solid {t['border2']};border-radius:8px;padding:2.5rem;
         box-shadow:0 0 40px {hex_to_rgba(t['accent'],0.15)};">
      <div style="font-family:Orbitron,sans-serif;font-size:1.3rem;font-weight:900;
                  background:{t['logo_grad']};
                  -webkit-background-clip:text;-webkit-text-fill-color:transparent;
                  background-clip:text;text-align:center;letter-spacing:0.15em;
                  margin-bottom:0.3rem;">⬡ IDS MONITOR</div>
      <div style="font-size:0.55rem;letter-spacing:0.3em;color:{t['text3']};
                  text-align:center;margin-bottom:2rem;">SECURE ACCESS PORTAL</div>
    </div>""", unsafe_allow_html=True)
    _,col,_=st.columns([1,2,1])
    with col:
        u=st.text_input("USERNAME",placeholder="admin")
        p=st.text_input("PASSWORD",type="password")
        if st.button("⬡  AUTHENTICATE",use_container_width=True):
            if CREDS.get(u) and CREDS[u]==p:
                st.session_state['ok']=True; st.session_state['u']=u; st.rerun()
            else: st.error("⚠ ACCESS DENIED")
    return False

# ─── Charts ───────────────────────────────────────────────────────────────────
def c_donut(df):
    vc=df['type'].value_counts().reset_index(); vc.columns=['t','n']
    colors=[ac(x) for x in vc['t']]
    fig=go.Figure(go.Pie(
        labels=vc['t'].str.upper(), values=vc['n'], hole=0.62,
        marker=dict(colors=colors, line=dict(color=T()['bg'],width=2)),
        textfont=dict(family='Share Tech Mono',size=8),
        hovertemplate='<b>%{label}</b><br>%{value}<extra></extra>',
    ))
    fig.add_annotation(
        text=f'<b>{len(df)}</b><br><span style="font-size:8px">ALERTS</span>',
        x=0.5,y=0.5,showarrow=False,
        font=dict(family='Orbitron',size=20,color=T()['text']))
    l=layout('DISTRIBUTION',h=280)
    l['showlegend']=True
    l['legend']=dict(bgcolor='rgba(0,0,0,0)',
                     font=dict(size=8,color=T()['text2']),
                     orientation='v',x=1.02,y=0.5)
    fig.update_layout(**l)
    return fig

def c_timeline(df_tl):
    fig=go.Figure()
    l=layout('ATTACK TIMELINE — 2H',h=260)
    if df_tl.empty:
        fig.update_layout(**l); return fig
    l['showlegend']=True
    l['legend']=dict(bgcolor='rgba(0,0,0,0)',
                     font=dict(size=8,color=T()['text2']),
                     orientation='h',x=0,y=-0.2)
    for typ,grp in df_tl.groupby('type'):
        color=ac(typ)
        r,g,b=int(color[1:3],16),int(color[3:5],16),int(color[5:7],16)
        fig.add_trace(go.Scatter(
            x=grp['t'], y=grp['n'], name=typ.upper(),
            fill='tozeroy', mode='lines',
            line=dict(color=color,width=1.5),
            fillcolor=f'rgba({r},{g},{b},0.08)',
        ))
    fig.update_layout(**l)
    return fig

def c_hourly(df):
    fig=go.Figure()
    l=layout('ALERTS / HOUR',h=260)
    if df.empty: fig.update_layout(**l); return fig
    df2=df.copy(); df2['hr']=pd.to_datetime(df2['ts']).dt.floor('H')
    grp=df2.groupby(['hr','type']).size().reset_index(name='n')
    for typ,g in grp.groupby('type'):
        fig.add_trace(go.Bar(
            x=g['hr'],y=g['n'],name=typ.upper(),
            marker_color=ac(typ),marker_line_width=0))
    l['showlegend']=True
    l['barmode']='stack'
    l['legend']=dict(bgcolor='rgba(0,0,0,0)',
                     font=dict(size=8,color=T()['text2']),
                     orientation='h',x=0,y=-0.2)
    fig.update_layout(**l)
    return fig

def c_ips(df_ip):
    fig=go.Figure()
    l=layout('TOP SOURCE IPs',h=280)
    if df_ip.empty: fig.update_layout(**l); return fig
    fig.add_trace(go.Bar(
        x=df_ip['n'], y=df_ip['ip'], orientation='h',
        marker=dict(color=[ac(t) for t in df_ip['type']],line=dict(width=0),opacity=0.85),
        text=df_ip['n'], textposition='outside',
        textfont=dict(size=9,color=T()['text2']),
        hovertemplate='<b>%{y}</b><br>%{x} alerts<extra></extra>',
    ))
    l['yaxis']['autorange']='reversed'
    fig.update_layout(**l)
    return fig

def c_violin(df):
    fig=go.Figure()
    l=layout('CONFIDENCE SCORE DISTRIBUTION',h=260)
    if df.empty: fig.update_layout(**l); return fig
    for typ,g in df.groupby('type'):
        if len(g)<3: continue
        color=ac(typ)
        r,g2,b=int(color[1:3],16),int(color[3:5],16),int(color[5:7],16)
        fig.add_trace(go.Violin(
            x=[typ.upper()]*len(g), y=g['score'].astype(float),
            name=typ.upper(), line_color=color,
            fillcolor=f'rgba({r},{g2},{b},0.13)',
            meanline_visible=True, points=False,
        ))
    fig.update_layout(**l)
    return fig

# ─── Main ─────────────────────────────────────────────────────────────────────
def main():
    if 'light' not in st.session_state:
        st.session_state['light'] = False

    inject_css()

    if not require_auth(): return

    t = T()

    # ── Sidebar ───────────────────────────────────────────────────────────────
    with st.sidebar:
        st.markdown(f"""
        <div style="font-family:Orbitron,sans-serif;font-size:0.9rem;font-weight:900;
                    background:{t['logo_grad']};-webkit-background-clip:text;
                    -webkit-text-fill-color:transparent;background-clip:text;
                    letter-spacing:0.15em;padding:0.6rem 0 0.4rem;">
            ⬡ IDS MONITOR</div>""", unsafe_allow_html=True)
        st.markdown(f'<div style="font-size:0.65rem;color:{t["text2"]};margin-bottom:0.8rem;">👤 {st.session_state.get("u","—")}</div>', unsafe_allow_html=True)

        col1, col2 = st.columns(2)
        with col1:
            if st.button("⏻  LOGOUT", use_container_width=True):
                st.session_state.clear(); st.rerun()
        with col2:
            mode_label = "☀ LIGHT" if not st.session_state['light'] else "🌑 DARK"
            if st.button(mode_label, use_container_width=True):
                st.session_state['light'] = not st.session_state['light']
                st.rerun()

        st.divider()
        st.markdown(f'<div class="sec" style="margin-top:0;color:{t["text3"]}">FILTERS</div>', unsafe_allow_html=True)
        atype   = st.selectbox("TYPE",    get_types(),       label_visibility='collapsed')
        show_m  = st.checkbox("Show mitigated", False)
        zd_only = st.checkbox("Zero-Day only",  False)
        minscore= st.slider("MIN SCORE", 0.0, 1.0, 0.0, 0.05)
        maxrows = st.slider("MAX ROWS",  50, 1000, 200)
        st.divider()

        st.markdown(f'<div class="sec" style="margin-top:0;color:{t["text3"]}">MITIGATE</div>', unsafe_allow_html=True)
        mid=st.number_input("ID",min_value=1,step=1,label_visibility='collapsed')
        if st.button("✓  MARK MITIGATED",use_container_width=True):
            if exe("UPDATE alerts SET mitigated=TRUE WHERE id=%s",(int(mid),)):
                st.success(f"✓ Alert {mid} mitigated"); time.sleep(0.5); st.rerun()
        st.divider()

        st.markdown(f'<div class="sec" style="margin-top:0;color:{t["text3"]}">REFRESH</div>', unsafe_allow_html=True)
        ref=st.slider("INTERVAL (s)",5,120,15)

    # ── Header ────────────────────────────────────────────────────────────────
    st.markdown(f"""
    <div class="hdr">
      <div>
        <div class="hdr-logo">⬡ IDS THREAT MONITOR</div>
        <div class="hdr-sub">Network Intrusion Detection &amp; Analysis Platform</div>
        <div class="live-pill"><span class="live-dot"></span>LIVE MONITORING</div>
      </div>
      <div>
        <div class="hdr-date">{datetime.now().strftime('%Y · %m · %d')}</div>
        <div class="hdr-time">{datetime.now().strftime('%H:%M:%S')}</div>
      </div>
    </div>""", unsafe_allow_html=True)

    # ── KPIs ──────────────────────────────────────────────────────────────────
    s=get_stats()
    lt=s['last'].strftime('%H:%M:%S') if s['last'] else '—'
    tl=('CRITICAL' if s['m5']>10 else ('HIGH' if s['m5']>3 else 'NOMINAL'))
    tc='#FF3B6B' if tl=='CRITICAL' else ('#FF8C00' if tl=='HIGH' else '#00C850')

    st.markdown(f"""
    <div class="kpi-strip">
      <div class="kpi k1">
        <div class="kpi-lbl">Total Alerts</div>
        <div class="kpi-val">{s['tot']:,}</div>
        <div class="kpi-sub">◆ ALL TIME</div>
      </div>
      <div class="kpi k2">
        <div class="kpi-lbl">Unmitigated</div>
        <div class="kpi-val">{s['unmit']:,}</div>
        <div class="kpi-sub">⬆ {s['h1']} THIS HOUR</div>
      </div>
      <div class="kpi k3">
        <div class="kpi-lbl">Zero-Day</div>
        <div class="kpi-val">{s['zd']:,}</div>
        <div class="kpi-sub">◆ DETECTED</div>
      </div>
      <div class="kpi k4">
        <div class="kpi-lbl">Last 5 Min</div>
        <div class="kpi-val">{s['m5']}</div>
        <div class="kpi-sub">● ACTIVE</div>
      </div>
      <div class="kpi k5">
        <div class="kpi-lbl">Threat Level</div>
        <div class="kpi-val" style="font-size:1.3rem;color:{tc};text-shadow:0 0 15px {tc}80;">{tl}</div>
        <div class="kpi-sub" style="color:{tc};">{lt}</div>
      </div>
    </div>""", unsafe_allow_html=True)

    # ── Data ──────────────────────────────────────────────────────────────────
    df    =get_alerts(maxrows,None if show_m else False,zd_only,atype,minscore)
    df_tl =get_timeline()
    df_ip =get_ips()

    if df.empty:
        st.markdown(f'<div style="text-align:center;padding:4rem;color:{t["text3"]};'
                    f'font-family:Orbitron,sans-serif;font-size:0.7rem;letter-spacing:0.3em;">'
                    f'NO ALERTS MATCH FILTERS</div>',unsafe_allow_html=True)
        time.sleep(ref); st.rerun(); return

    # ── Charts row 1 ──────────────────────────────────────────────────────────
    st.markdown('<div class="sec">THREAT ANALYSIS</div>', unsafe_allow_html=True)
    r1,r2,r3=st.columns([1,2,2])
    with r1: st.plotly_chart(c_donut(df),    use_container_width=True,config={'displayModeBar':False})
    with r2: st.plotly_chart(c_timeline(df_tl),use_container_width=True,config={'displayModeBar':False})
    with r3: st.plotly_chart(c_hourly(df),   use_container_width=True,config={'displayModeBar':False})

    # ── Charts row 2 ──────────────────────────────────────────────────────────
    r4,r5=st.columns([1,2])
    with r4: st.plotly_chart(c_ips(df_ip),   use_container_width=True,config={'displayModeBar':False})
    with r5: st.plotly_chart(c_violin(df),   use_container_width=True,config={'displayModeBar':False})

    # ── Threat feed ───────────────────────────────────────────────────────────
    st.markdown('<div class="sec">LIVE THREAT FEED</div>', unsafe_allow_html=True)
    rows=''
    for _,row in df.head(100).iterrows():
        ts  =pd.to_datetime(row['ts']).strftime('%m-%d %H:%M:%S')
        sc  =float(row['score'] or 0)
        bw  =max(int(sc*55),2)
        col ='#FF3B6B' if sc>0.7 else ('#FF8C00' if sc>0.4 else '#9B30FF')
        zd  =f'<span style="color:#DA70FF;font-size:0.62rem;">⬡ YES</span>' if row['zd'] else f'<span style="color:{t["border2"]};">—</span>'
        rows+=f"""
        <div class="feed-row">
          <span style="color:{t['text3']}">#{row['id']}</span>
          <span style="color:{t['text2']};font-size:0.62rem">{ts}</span>
          <span style="color:{t['text']}">{str(row['src'] or '—')}</span>
          <span style="color:{t['text2']}">{str(row['dst'] or '—')}</span>
          <span style="color:{t['text3']}">{row['proto'] or '—'}</span>
          <span>{badge(row['type'])}</span>
          <span><div class="sbar-wrap">
            <div class="sbar" style="width:{bw}px;background:{col}"></div>
            <span style="color:{col};font-size:0.62rem">{sc:.2f}</span>
          </div></span>
          <span>{zd}</span>
        </div>"""

    st.markdown(f"""
    <div class="feed-wrap">
      <div class="feed-head">
        <span>ID</span><span>TIMESTAMP</span><span>SOURCE IP</span>
        <span>DEST IP</span><span>PROTO</span><span>ATTACK TYPE</span>
        <span>CONFIDENCE</span><span>ZERO-DAY</span>
      </div>
      <div class="feed-scroll">{rows}</div>
    </div>""", unsafe_allow_html=True)

    # ── Inspector ─────────────────────────────────────────────────────────────
    with st.expander("⬡  RAW EVENT INSPECTOR"):
        sid=st.selectbox("Alert",df['id'].tolist(),label_visibility='collapsed')
        r=df[df['id']==sid]
        if not r.empty:
            raw=r.iloc[0]['raw']
            try:    st.json(json.loads(raw) if isinstance(raw,str) else raw)
            except: st.code(str(raw),language='json')

    # ── Footer ────────────────────────────────────────────────────────────────
    st.markdown(f"""
    <div style="margin-top:2rem;padding-top:0.8rem;border-top:1px solid {t['border']};
                display:flex;justify-content:space-between;
                font-size:0.55rem;letter-spacing:0.18em;color:{t['text3']};">
      <span>IDS THREAT MONITOR v3.1</span>
      <span>NEXT REFRESH: {ref}s — {datetime.now().strftime('%H:%M:%S')}</span>
      <span>OPERATOR: {st.session_state.get('u','—').upper()}</span>
    </div>""", unsafe_allow_html=True)

    time.sleep(ref)
    st.rerun()

if __name__ == '__main__':
    main()
