import os
import matplotlib.pyplot as plt

def create_visualizations(df, output_dir):
    """
    Çıkarılan özellikler üzerinden grafikler oluşturur ve kaydeder.
    1. TLD dağılımı -> bar chart
    2. URL uzunluğu -> histogram
    3. Özel karakter -> dağılım grafiği (scatter)
    """
    print("[3/3] Grafikler oluşturuluyor...")
    
    # Klasör yoksa oluştur
    os.makedirs(output_dir, exist_ok=True)
    
    # 1. En Çok Kullanılan TLD'ler (Bar Grafiği)
    plt.figure(figsize=(10, 6))
    top_tlds = df['tld'].value_counts().head(10)
    top_tlds.plot(kind='bar', color='#4C72B0', edgecolor='black')
    plt.title('Top 10 TLD (Alan Adı Uzantısı) Dağılımı', fontsize=14)
    plt.xlabel('TLD', fontsize=12)
    plt.ylabel('Frekans (Adet)', fontsize=12)
    plt.xticks(rotation=45)
    plt.grid(axis='y', linestyle='--', alpha=0.7)
    plt.tight_layout()
    plt.savefig(os.path.join(output_dir, 'tld_bar_chart.png'))
    plt.close()

    # 2. URL Uzunluğu Dağılımı (Histogram)
    plt.figure(figsize=(10, 6))
    # Çok uzun outlier'lar grafiği okunmaz yapabileceği için gösterimi 0-150 karakter ile sınırlandırdık
    plt.hist(df['url_length'], bins=50, color='#55A868', edgecolor='black', range=(0, 150)) 
    plt.title('URL Uzunluğu Dağılımı', fontsize=14)
    plt.xlabel('URL Uzunluğu (Karakter Sayısı)', fontsize=12)
    plt.ylabel('Frekans (Adet)', fontsize=12)
    plt.grid(axis='y', linestyle='--', alpha=0.7)
    plt.tight_layout()
    plt.savefig(os.path.join(output_dir, 'url_length_histogram.png'))
    plt.close()

    # 3. Özel Karakter Dağılımı (Scatter Plot)
    # URL Uzunluğu vs Özel Karakter Sayısı
    plt.figure(figsize=(10, 6))
    plt.scatter(df['url_length'], df['special_char_count'], alpha=0.3, color='#C44E52')
    plt.title('URL Uzunluğu ile Özel Karakter Sayısı İlişkisi', fontsize=14)
    plt.xlabel('URL Uzunluğu', fontsize=12)
    plt.ylabel('Özel Karakter Sayısı', fontsize=12)
    plt.grid(True, linestyle='--', alpha=0.7)
    plt.tight_layout()
    plt.savefig(os.path.join(output_dir, 'special_char_scatter.png'))
    plt.close()

    print(f"      Başarılı! Grafikler '{output_dir}' klasörüne kaydedildi.\n")
