import os
import sys
from data_loader import load_usom_data
from feature_extractor import extract_features
from visualizer import create_visualizations
from reporter import generate_report

if hasattr(sys.stdout, 'reconfigure'):
    sys.stdout.reconfigure(encoding='utf-8')

def main():
    print("=== USOM URL Analiz Projesi Başlatıldı ===\n")
    
    # Yollar
    base_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    raw_data_path = os.path.join(base_dir, 'data', 'raw', 'url-list.txt')
    processed_data_path = os.path.join(base_dir, 'data', 'processed', 'analyzed_urls.csv')
    figures_dir = os.path.join(base_dir, 'outputs', 'figures')
    
    try:
        # 1. Veriyi Yükle
        df = load_usom_data(raw_data_path)
        
        # 2. Özellikleri Çıkar
        df_features = extract_features(df)
        
        # İşlenmiş veriyi kaydet
        df_features.to_csv(processed_data_path, index=False, encoding='utf-8')
        print(f"[*] İşlenmiş veri kaydedildi: {processed_data_path}\n")
        
        # 3. Raporu Konsola Yazdır
        generate_report(df_features)
        
        # 4. Görselleştir
        create_visualizations(df_features, figures_dir)
        
        print("=== İşlem Tamamlandı! ===")
        
    except Exception as e:
        print(f"\n[HATA] Bir sorun oluştu: {e}")

if __name__ == "__main__":
    main()
