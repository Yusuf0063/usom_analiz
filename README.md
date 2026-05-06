# USOM URL Analizi ve Kurumsal Seviye Tehdit Sınıflandırma Sistemi (Enterprise Edition)

Bu proje, USOM (Ulusal Siber Olaylara Müdahale Merkezi) verilerini kullanarak geliştirilmiş, yüksek performanslı ve düşük hatalı bir URL oltalama (phishing) tespit platformudur. Akademik bir bitirme tezi kapsamında prototipten kurumsal (Enterprise) seviyeye evrilmiştir.

## 🚀 Projenin Öne Çıkan Özellikleri

1.  **Kurumsal Özellik Mühendisliği (25+ Features):** Sistem, URL'i sadece bir metin olarak değil; Alan Adı (Domain) ve Alt Yollar (Path) olarak ikiye ayırarak analiz eder. Entropi, rakam/harf oranları ve yapısal karmaşıklık gibi 25'ten fazla derin özellik çıkarılır.
2.  **XGBoost ile Yüksek Performans:** Model mimarisi **XGBoost (Extreme Gradient Boosting)** üzerine kurulmuştur. Agresif hiperparametre optimizasyonu ve "Regularization" teknikleriyle ezberleme (overfitting) engellenmiştir.
3.  **Data Leakage (Veri Sızıntısı) Koruması:** Makine öğrenmesi modellerinde sıkça yapılan protokol (http/https) bazlı ezberleme hatası giderilmiştir. Model, linkin başındaki protokolden bağımsız olarak yapısal tehdidi tespit eder.
4.  **Dinamik Karar Eşiği (Threshold Tuning):** Standart %50 karar eşiği yerine, Yanlış Pozitif Oranını (FPR) minimize eden algoritmik olarak hesaplanmış **0.66 eşik değeri** kullanılır. Bu sayede yanlış alarmlar %1.2 seviyesine indirilmiştir.
5.  **Bulanık Eşleşme (Fuzzy Matching):** `Levenshtein` mesafesi kullanarak; bankalar, e-devlet ve popüler alışveriş sitelerini taklit eden (örn: `ziraat-online-destek.com`) adresleri anında yakalar.
6.  **Akademik Sunum Modülü:** `/sunum` endpoint'i üzerinden ulaşılan, jüri ve akademik sunumlar için optimize edilmiş profesyonel raporlama ve görselleştirme sayfası.

---

## 📊 Performans Metrikleri (900.000 Veri Üzerinde)

-   **Genel Doğruluk (Accuracy):** %98.8
-   **Yanlış Pozitif Oranı (False Positive Rate):** %1.2 (Temiz siteler için)
-   **Model:** XGBoost v3.2 (Enterprise Optimized)

---

## ⚙️ Kurulum

Proje Python kullanılarak geliştirilmiştir. Gerekli kütüphaneleri yüklemek için:

```bash
pip install -r requirements.txt
```

**Not:** Büyük veri setleri (Tranco ve USOM listeleri) GitHub `.gitignore` dosyasında hariç tutulmuştur. Eğitim yapmak için bu dosyaları `data/raw/` dizinine yerleştirmeniz gerekmektedir.

---

## 🖥️ Kullanım

### 1. Model Eğitimi ve Optimizasyon
Yeni verilerle modeli eğitmek ve en iyi eşik değerini (threshold) hesaplamak için:
```bash
python src/model_trainer.py
```

### 2. Canlı Web Analiz Paneli
Sistemi görsel olarak test etmek ve `/sunum` sayfasına ulaşmak için:
```bash
python app.py
```
Ardından tarayıcıdan **[http://127.0.0.1:5000](http://127.0.0.1:5000)** adresine gidin.

---

## 📄 Lisans
Bu proje akademik eğitim amaçlı geliştirilmiştir. İzinsiz ticari kullanımı önerilmez.
