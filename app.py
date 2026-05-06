import os
import sys
import pandas as pd
import math
import re
import joblib
import whois
import json
import Levenshtein
from urllib.parse import urlparse
from datetime import datetime
from flask import Flask, request, render_template, send_from_directory

if hasattr(sys.stdout, 'reconfigure'):
    sys.stdout.reconfigure(encoding='utf-8')

app = Flask(__name__)

# src klasörünü yola ekle ki feature_extractor'ı import edebilelim
sys.path.append(os.path.join(os.path.dirname(os.path.abspath(__file__)), 'src'))
from feature_extractor import extract_features

# Model ve Config yükleme
base_dir = os.path.dirname(os.path.abspath(__file__))
model_path = os.path.join(base_dir, 'outputs', 'xgboost_model.pkl')
config_path = os.path.join(base_dir, 'outputs', 'model_config.json')

xgb_model = None
if os.path.exists(model_path):
    xgb_model = joblib.load(model_path)

optimal_threshold = 0.68 # Default
if os.path.exists(config_path):
    with open(config_path, 'r') as f:
        config = json.load(f)
        optimal_threshold = config.get('optimal_threshold', 0.68)

GLOBAL_TARGETS = []
tranco_path = os.path.join(base_dir, 'data', 'raw', 'tranco.csv')
if os.path.exists(tranco_path):
    with open(tranco_path, 'r', encoding='utf-8') as f:
        for i, line in enumerate(f):
            if i >= 500: break
            parts = line.strip().split(',')
            if len(parts) >= 2:
                brand = parts[1].split('.')[0].lower()
                if len(brand) >= 5: GLOBAL_TARGETS.append(brand)

LOCAL_TARGETS = ['ziraat', 'ziraatbank', 'garanti', 'garantibbva', 'isbankasi', 'akbank', 'yapikredi', 'finansbank', 'halkbank', 'vakifbank', 'denizbank', 'kuveytturk', 'papara', 'payfix', 'turkiyefinans', 'enpara', 'odeabank', 'ingbank', 'sekerbank', 'anadolubank', 'burganbank', 'edevlet', 'turkiyegov', 'kosgeb', 'iskur', 'emniyet', 'adalet', 'geliridaresi', 'pttkargo', 'yurticikargo', 'araskargo', 'mngkargo', 'suratkargo', 'upsturkiye', 'dhlexpress', 'fedex', 'trendyol', 'sahibinden', 'hepsiburada', 'amazon', 'yemeksepeti', 'getir', 'ciceksepeti', 'dolap', 'turkcell', 'turktelekom', 'vodafone', 'enerjisa']
ALL_TARGETS = set(LOCAL_TARGETS + GLOBAL_TARGETS)

WHITELIST_DOMAINS = [
    'amazonaws.com', 'sharepoint.com', 'google.com', 'drive.google.com', 'docs.google.com', 
    'microsoft.com', 'office.com', 'github.com', 'apple.com', 'icloud.com', 'linkedin.com',
    'youtube.com', 'aws.amazon.com', 'azure.com', 'slack.com', 'zoom.us', 'ntv.com.tr'
]
SAFE_EXTENSIONS = ['.gov.tr', '.edu.tr', '.bel.tr', '.pol.tr']

def get_fuzzy_matches(url):
    IGNORE_WORDS = {'click', 'buzz', 'online', 'store', 'shop', 'site', 'info', 'com', 'net', 'org', 'xyz', 'top', 'tech', 'link', 'live', 'club', 'vip', 'pro', 'art', 'icu', 'app', 'dev'}
    words = re.split(r'[-./_&=?]', url.lower())
    matches = []
    for w in words:
        if len(w) < 5 or w in IGNORE_WORDS: continue
        for target in ALL_TARGETS:
            if w == target: continue
            dist = Levenshtein.distance(w, target)
            if dist == 1 or dist == 2:
                matches.append({"sahte": w, "gercek": target})
                break
    return matches

def get_whois_info(url):
    try:
        if not url.startswith(('http://', 'https://')):
            url = 'http://' + url
        domain = urlparse(url).netloc
        if domain.startswith('www.'):
            domain = domain[4:]
            
        ip_pattern = re.compile(r'^(?:[0-9]{1,3}\.){3}[0-9]{1,3}')
        if ip_pattern.match(domain):
            return None
            
        w = whois.whois(domain)
        creation_date = w.creation_date
        if type(creation_date) is list: creation_date = creation_date[0]
            
        registrar = w.registrar
        if type(registrar) is list: registrar = registrar[0]
            
        age_days = None
        if creation_date:
            if hasattr(creation_date, 'tzinfo') and creation_date.tzinfo is not None:
                creation_date = creation_date.replace(tzinfo=None)
            age_days = (datetime.now() - creation_date).days
            
        return {
            'domain': domain,
            'creation_date': creation_date.strftime('%Y-%m-%d') if creation_date else 'Gizli/Bilinmiyor',
            'registrar': registrar[:30] + '...' if registrar and len(registrar) > 30 else (registrar if registrar else 'Bilinmiyor'),
            'age_days': age_days
        }
    except Exception as e:
        print("WHOIS ERROR:", e)
        return None

def calculate_risk(url):
    # Yeni Kurumsal (25+ Feature) Analiz Mimarisi
    df_single = pd.DataFrame({'url': [url], 'label': [0]})
    # Log kirliliğini önlemek için sys.stdout'u geçici olarak devre dışı bırak
    import io
    old_stdout = sys.stdout
    sys.stdout = io.StringIO()
    df_features = extract_features(df_single)
    sys.stdout = old_stdout
    
    # Tüm özellikleri al
    features_dict = df_features.iloc[0].to_dict()
    
    url_length = features_dict['url_length']
    dots = features_dict['num_dots_domain']
    entropy = features_dict['domain_entropy']
    phishing_count = features_dict['has_suspicious_keywords']
    is_ip = features_dict['has_ip']
    fuzzy_count = features_dict['fuzzy_phishing_count']
    special_chars = features_dict['num_percent'] # Eskiden special_char_count'tu, arayüz için bunu gönderelim
    
    score = url_length + (features_dict['num_subdomains'] * 10) + (entropy * 10) + (phishing_count * 50) + (fuzzy_count * 75) + (is_ip * 100)
    
    # Domain Parse Etme (Whitelist için)
    parsed_domain = urlparse(url if url.startswith(('http://', 'https://')) else 'http://' + url).netloc.lower()
    if parsed_domain.startswith('www.'): parsed_domain = parsed_domain[4:]
    
    is_whitelisted = any(parsed_domain == wd or parsed_domain.endswith('.' + wd) for wd in WHITELIST_DOMAINS)
    if not is_whitelisted:
        is_whitelisted = any(parsed_domain.endswith(ext) for ext in SAFE_EXTENSIONS)
    
    whois_data = get_whois_info(url)
    fuzzy_matches = get_fuzzy_matches(url)
    
    ai_prediction = None
    ai_prob = None
    if xgb_model is not None:
        exclude_cols = ['url', 'label', 'tld', 'risk_score', 'is_anomaly', 'is_https', 'has_port']
        feature_cols = [col for col in df_features.columns if col not in exclude_cols]
        X = df_features[feature_cols]
        
        ai_prob = xgb_model.predict_proba(X)[0][1] * 100
        threshold_percent = optimal_threshold * 100
        ai_prediction = "ZARARLI" if ai_prob >= threshold_percent else "GÜVENLİ"
        
    if is_whitelisted:
        score = 0
        ai_prob = 0.0
        ai_prediction = "GÜVENLİ (WHITELIST)"
        fuzzy_matches = [] 
    
    return int(score), url_length, special_chars, dots, entropy, phishing_count, is_ip, ai_prediction, ai_prob, whois_data, fuzzy_matches

@app.route("/", methods=["GET", "POST"])
def index():
    if request.method == "POST":
        url = request.form.get("url", "").strip()
        if url:
            score, length, special, dots, entropy, phishing, is_ip, ai_pred, ai_prob, whois_data, fuzzy_matches = calculate_risk(url)
            return render_template('index.html', url=url, score=score, length=length, special=special, dots=dots, entropy=entropy, phishing=phishing, is_ip=is_ip, ai_prediction=ai_pred, ai_prob=ai_prob, whois_data=whois_data, fuzzy_matches=fuzzy_matches)
            
    return render_template('index.html', score=None)

@app.route('/sunum')
def sunum():
    return render_template('sunum.html')

@app.route('/figures/<filename>')
def figures(filename):
    figures_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'outputs', 'figures')
    return send_from_directory(figures_dir, filename)

@app.route('/report')
def report():
    csv_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'data', 'processed', 'analyzed_urls.csv')
    if not os.path.exists(csv_path):
        return render_template('report.html', error="Analiz edilmiş veri (analyzed_urls.csv) bulunamadı.")
    
    import pandas as pd
    try:
        df = pd.read_csv(csv_path)
    except Exception as e:
        return render_template('report.html', error=str(e))
    
    # Analiz Raporu varsayılan kolonlar
    tlds = df['tld'].value_counts().head(10).items() if 'tld' in df.columns else []
    
    stats = {
        'mean_length': df['url_length'].mean(),
        'max_length': df['url_length'].max(),
        'mean_entropy': df['domain_entropy'].mean() if 'domain_entropy' in df.columns else df['entropy'].mean() if 'entropy' in df.columns else 0,
        'anomaly_count': 0,
        'phishing_count': (df['has_suspicious_keywords'] > 0).sum() if 'has_suspicious_keywords' in df.columns else 0,
        'ip_count': df['has_ip'].sum() if 'has_ip' in df.columns else 0
    }
    
    top_risk = []
    if 'risk_score' in df.columns:
        top_risk = df[['url', 'risk_score']].sort_values(by='risk_score', ascending=False).head(10).to_dict('records')
        
    top_entropy = []
    if 'domain_entropy' in df.columns:
        top_entropy = df[['url', 'domain_entropy']].sort_values(by='domain_entropy', ascending=False).head(5).to_dict('records')
        
    top_special = []
    anomalous = []
    
    return render_template('report.html', tlds=tlds, stats=stats, top_risk=top_risk, top_entropy=top_entropy, top_special=top_special, anomalous=anomalous)

if __name__ == "__main__":
    print("=========================================")
    print(" İleri Seviye (Enterprise) Web Arayüzü Başlatıldı!")
    print(f" Aktif Yapay Zeka Karar Eşiği (Threshold): {optimal_threshold:.2f}")
    print(" Tarayıcınızda şu adrese gidin: http://127.0.0.1:5000")
    print(" Çıkmak için CTRL+C tuşlarına basın.")
    print("=========================================\n")
    app.run(debug=True)
