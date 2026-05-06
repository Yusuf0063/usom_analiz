import os
import pandas as pd

def load_usom_data(file_path):
    """
    USOM TXT dosyasından URL'leri okur ve temiz bir Pandas DataFrame olarak döndürür.
    """
    print(f"[1/3] Veri yükleniyor: {file_path} ...")
    
    if not os.path.exists(file_path):
        raise FileNotFoundError(f"Hata: {file_path} bulunamadı. Lütfen url-list.txt dosyasını data/raw/ klasörüne ekleyin.")
        
    # TXT dosyasını satır satır okuma
    with open(file_path, 'r', encoding='utf-8') as file:
        lines = file.readlines()
        
    # Temizleme (Boşlukları ve boş satırları çıkarma)
    urls = [line.strip() for line in lines if line.strip()]
    
    # DataFrame oluşturma
    df = pd.DataFrame(urls, columns=['url'])
    print(f"      Başarılı! Toplam {len(df)} URL yüklendi.\n")
    
    return df
