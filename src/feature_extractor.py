import pandas as pd
import math
import re
from urllib.parse import urlparse
import Levenshtein
import os

def calculate_entropy(text):
    if not text:
        return 0
    entropy = 0
    for x in set(text):
        p_x = float(text.count(x)) / len(text)
        entropy -= p_x * math.log(p_x, 2)
    return entropy

def extract_features(df):
    print("[2/3] Kurumsal (Enterprise) 25+ Özellik (Feature) çıkarılıyor...")
    
    # URL parse işlemi (Hata almamak için http eklemesi yapıyoruz geçici olarak)
    def parse_url(url):
        if not url.startswith('http'):
            url = 'http://' + url
        return urlparse(url)

    df['parsed'] = df['url'].apply(parse_url)
    df['domain'] = df['parsed'].apply(lambda x: x.netloc.split(':')[0]) # Portu ayır
    df['path'] = df['parsed'].apply(lambda x: x.path + x.params + x.query + x.fragment)
    
    # 1. Uzunluk Özellikleri
    df['url_length'] = df['url'].apply(len)
    df['domain_length'] = df['domain'].apply(len)
    df['path_length'] = df['path'].apply(len)
    
    # 2. Karakteristik Sayılar (Domain ve Path Ayrı)
    df['num_dots_domain'] = df['domain'].apply(lambda x: x.count('.'))
    df['num_dots_path'] = df['path'].apply(lambda x: x.count('.'))
    df['num_hyphens_domain'] = df['domain'].apply(lambda x: x.count('-'))
    df['num_hyphens_path'] = df['path'].apply(lambda x: x.count('-'))
    df['num_slashes_path'] = df['path'].apply(lambda x: x.count('/'))
    df['num_percent'] = df['url'].apply(lambda x: x.count('%'))
    df['num_digits_domain'] = df['domain'].apply(lambda x: sum(c.isdigit() for c in x))
    
    # Subdomain sayısı (TLD ve ana domain çıkarılırsa kabaca nokta sayısı - 1'dir)
    df['num_subdomains'] = df['num_dots_domain'].apply(lambda x: max(0, x - 1))
    
    # 3. Oranlar
    df['digit_ratio'] = df['url'].apply(lambda x: sum(c.isdigit() for c in x) / max(1, len(x)))
    df['letter_ratio'] = df['url'].apply(lambda x: sum(c.isalpha() for c in x) / max(1, len(x)))
    
    # 4. Şüpheli Patternler
    ip_pattern = re.compile(r'^(?:[0-9]{1,3}\.){3}[0-9]{1,3}')
    df['has_ip'] = df['domain'].apply(lambda x: 1 if ip_pattern.search(x) else 0)
    
    phishing_keywords = ['login', 'secure', 'account', 'update', 'bank', 'verify', 'password', 'credential', 'admin', 'polis', 'ptt', 'e-devlet', 'ceza', 'kargo', 'aidat', 'banka', 'guvenlik', 'hesap', 'dogrulama', 'odeme', 'vergi']
    df['has_suspicious_keywords'] = df['url'].apply(lambda x: sum(1 for word in phishing_keywords if word in x.lower()))
    
    # 5. Protokol ve Port
    df['is_https'] = df['url'].apply(lambda x: 1 if x.startswith('https://') else 0)
    
    def check_port(parsed):
        try:
            return 1 if parsed.port else 0
        except ValueError: # IPv6 veya bozuk URL'ler ValueError fırlatabilir
            return 0
            
    df['has_port'] = df['parsed'].apply(check_port)
    
    # 6. Kompleksite (En Önemlisi: Entropi Ayrımı)
    df['domain_entropy'] = df['domain'].apply(calculate_entropy)
    df['path_entropy'] = df['path'].apply(calculate_entropy)
    
    # 7. Bulanık Oltalama (Fuzzy Phishing) - Levenshtein
    print("      -> Bulanık Oltalama (Yerel + Global) hedefleri yükleniyor...")
    local_targets = ['ziraat', 'ziraatbank', 'garanti', 'garantibbva', 'isbankasi', 'akbank', 'yapikredi', 'finansbank', 'halkbank', 'vakifbank', 'denizbank', 'kuveytturk', 'papara', 'payfix', 'turkiyefinans', 'enpara', 'odeabank', 'ingbank', 'sekerbank', 'anadolubank', 'burganbank', 'edevlet', 'turkiyegov', 'kosgeb', 'iskur', 'emniyet', 'adalet', 'geliridaresi', 'pttkargo', 'yurticikargo', 'araskargo', 'mngkargo', 'suratkargo', 'upsturkiye', 'dhlexpress', 'fedex', 'trendyol', 'sahibinden', 'hepsiburada', 'amazon', 'yemeksepeti', 'getir', 'ciceksepeti', 'dolap', 'turkcell', 'turktelekom', 'vodafone', 'enerjisa']
    
    global_targets = []
    base_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    tranco_path = os.path.join(base_dir, 'data', 'raw', 'tranco.csv')
    if os.path.exists(tranco_path):
        with open(tranco_path, 'r', encoding='utf-8') as f:
            for i, line in enumerate(f):
                if i >= 500: break
                parts = line.strip().split(',')
                if len(parts) >= 2:
                    brand = parts[1].split('.')[0].lower()
                    if len(brand) >= 5: global_targets.append(brand)
    all_targets = set(local_targets + global_targets)
    
    def check_fuzzy(url):
        IGNORE_WORDS = {'click', 'buzz', 'online', 'store', 'shop', 'site', 'info', 'com', 'net', 'org', 'xyz', 'top', 'tech', 'link', 'live', 'club', 'vip', 'pro', 'art', 'icu', 'app', 'dev'}
        words = re.split(r'[-./_&=?]', url.lower())
        fuzzy_count = 0
        for w in words:
            if len(w) < 5 or w in IGNORE_WORDS: continue
            for target in all_targets:
                if w == target: continue
                dist = Levenshtein.distance(w, target)
                if dist == 1 or dist == 2:
                    fuzzy_count += 1
                    break
        return fuzzy_count
        
    df['fuzzy_phishing_count'] = df['url'].apply(check_fuzzy)
    
    # Gereksiz objeleri bellekten sil
    df.drop(columns=['parsed', 'domain', 'path'], inplace=True)
    
    print("      Başarılı! 20+ Özellik eklendi.\n")
    return df
