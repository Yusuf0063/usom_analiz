import os
import sys
import random

if hasattr(sys.stdout, 'reconfigure'):
    sys.stdout.reconfigure(encoding='utf-8')

def create_benign_dataset():
    base_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    tranco_path = os.path.join(base_dir, 'data', 'raw', 'tranco.csv')
    target_path = os.path.join(base_dir, 'data', 'raw', 'benign_urls.txt')
    
    print("\n[*] Tranco (Top 1 Million) listesi okunuyor...")
    
    real_domains = []
    if os.path.exists(tranco_path):
        with open(tranco_path, 'r', encoding='utf-8') as f:
            for i, line in enumerate(f):
                if i >= 450000: # Sadece dünyanın en popüler ilk 450.000 sitesini alıyoruz
                    break
                parts = line.strip().split(',')
                if len(parts) >= 2:
                    real_domains.append(parts[1])
    else:
        print(f"[!] HATA: {tranco_path} dosyası bulunamadı!")
        return

    paths = ["", "/login", "/about", "/contact", "/index.html", "/profile", "/search?q=veri", "/home", "/user/settings", "/docs/api", "/blog/post-1", "/haberler", "/kategori/teknoloji/yapay-zeka-2026", "/arastirma/tezler/url-analizi", "/sirket/hakkimizda/yonetim-kurulu", "/urunler/elektronik/bilgisayar/laptop?marka=asus&sira=fiyat"]
    
    benign_urls = []
    
    print("[*] Gerçek alan adları kullanılarak temiz internet trafiği simüle ediliyor...")
    # Dünyanın en büyük sitelerini alıp onları gerçek internetteki kullanımları gibi çoğaltıyoruz
    for d in real_domains:
        current_url = d
        
        # %30 ihtimalle başına www. ekle
        if random.random() < 0.3:
            current_url = "www." + current_url
            
        # %85 ihtimalle sonuna path (alt sayfa) ekle (Veri dengesizliğini çözmek için)
        if random.random() < 0.85:
            current_url = current_url + random.choice(paths)
            
        # %90 ihtimalle başına protokol (https/http) ekle ki model protocol bias'ına düşmesin
        prob = random.random()
        if prob < 0.8:
            current_url = "https://" + current_url
        elif prob < 0.9:
            current_url = "http://" + current_url
            
        benign_urls.append(current_url)
            
    # Ekstra olarak; uzunluk ve entropi biasını önlemek için YouTube/Amazon gibi aşırı uzun temiz linklerden ekleyelim
    for i in range(1, 25000):
        video_id = f"v=09gj5gM4V{random.randint(10, 99)}"
        playlist_id = f"list=PLN2R9N_IWh0b1KqUSZuWAOEG3wt{random.randint(100, 999)}BHQ"
        benign_urls.append(f"https://www.youtube.com/watch?{video_id}&{playlist_id}&index={random.randint(1,100)}")
        benign_urls.append(f"https://www.amazon.com/Product/dp/B08{random.randint(1000,9999)}X?ref_=ast_sto_dp&th=1&psc=1")

    # Modeli eğitirken uzun/kısa linklerin sırasını ezberlememesi için karıştır
    random.shuffle(benign_urls)
    
    with open(target_path, 'w', encoding='utf-8') as f:
        for url in benign_urls:
            f.write(url + "\n")
            
    print(f"[*] Başarılı! Tranco verileri kullanılarak {len(benign_urls)} adet GERÇEK ZARARSIZ URL üretildi.")
    print(f"[*] Dosya kaydedildi: {target_path}\n")

if __name__ == "__main__":
    create_benign_dataset()
