import pandas as pd

def generate_report(df):
    """
    Kullanıcının istediği spesifik analizleri konsola tablo ve print olarak basar.
    """
    print("\n" + "="*60)
    print(" 📊 DETAYLI VERİ ANALİZ RAPORU ")
    print("="*60 + "\n")

    # 1. En çok kullanılan TLD (Top 10)
    print("1. EN ÇOK KULLANILAN TLD (TOP 10)")
    print("-" * 35)
    top_tlds = df['tld'].value_counts().head(10).reset_index()
    top_tlds.columns = ['TLD', 'Frekans']
    print(top_tlds.to_string(index=False))
    print("\n")

    # 2. URL Uzunluk İstatistikleri
    print("2. URL UZUNLUK İSTATİSTİKLERİ")
    print("-" * 35)
    length_stats = df['url_length'].describe()[['mean', 'min', 'max', '50%']].to_frame().T
    length_stats.columns = ['Ortalama', 'Min', 'Max', 'Medyan']
    print(length_stats.round(2).to_string(index=False))
    print("\n")

    # 3. En Yüksek Özel Karakterli URL'ler (Top 5)
    print("3. EN YÜKSEK ÖZEL KARAKTER İÇEREN URL'LER (TOP 5)")
    print("-" * 60)
    top_special_chars = df[['url', 'special_char_count', 'dot_count', 'dash_count']].sort_values(by='special_char_count', ascending=False).head(5)
    # Konsola sığması için uzun URL'leri kırpalım
    top_special_chars['url'] = top_special_chars['url'].apply(lambda x: x[:47] + "..." if len(x) > 50 else x)
    print(top_special_chars.to_string(index=False))
    print("\n")

    # 4. En Yüksek Risk Skoruna Sahip URL'ler (Top 10)
    print("4. EN YÜKSEK RİSK SKORUNA SAHİP URL'LER (TOP 10)")
    print("-" * 60)
    top_risky = df[['url', 'risk_score']].sort_values(by='risk_score', ascending=False).head(10)
    top_risky['url'] = top_risky['url'].apply(lambda x: x[:47] + "..." if len(x) > 50 else x)
    print(top_risky.to_string(index=False))
    print("\n")

    # 5. Anomali Tespiti Sonuçları
    print("5. ANOMALİ TESPİTİ (URL Uzunluğuna Göre)")
    print("-" * 60)
    anomalies = df[df['is_anomaly']]
    anomaly_count = len(anomalies)
    
    mean_len = df['url_length'].mean()
    std_len = df['url_length'].std()
    threshold = mean_len + (2 * std_len)
    
    print(f"Eşik Değer (Ortalama + 2*STD): {threshold:.2f} karakter")
    print(f"Toplam Anormal URL Sayısı: {anomaly_count}")
    print("\nÖrnek Anormal URL'ler (En Uzun 10):")
    
    top_anomalies = anomalies[['url', 'url_length']].sort_values(by='url_length', ascending=False).head(10)
    top_anomalies['url'] = top_anomalies['url'].apply(lambda x: x[:47] + "..." if len(x) > 50 else x)
    print(top_anomalies.to_string(index=False))
    print("\n")

    # 6. İleri Seviye Özellikler (NLP & Karmaşıklık)
    print("6. İLERİ SEVİYE ÖZELLİKLER (NLP & KARMAŞIKLIK)")
    print("-" * 60)
    avg_entropy = df['entropy'].mean()
    print(f"Genel Ortalama Entropi (Karmaşıklık Skoru): {avg_entropy:.2f}")
    
    print("\nEn Yüksek Entropiye Sahip URL'ler (Muhtemel DGA):")
    top_entropy = df[['url', 'entropy']].sort_values(by='entropy', ascending=False).head(5)
    top_entropy['url'] = top_entropy['url'].apply(lambda x: x[:47] + "..." if len(x) > 50 else x)
    print(top_entropy.to_string(index=False))
    
    total_phishing = df[df['phishing_word_count'] > 0]
    print(f"\nİçinde Oltalama (Phishing) Kelimesi Geçen URL Sayısı: {len(total_phishing)}")
    
    total_ip = df[df['is_ip']]
    print(f"Doğrudan IP Adresi Kullanan URL Sayısı: {len(total_ip)}")
    print("\n" + "="*60 + "\n")
