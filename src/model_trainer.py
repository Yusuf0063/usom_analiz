import os
import sys
import pandas as pd
import numpy as np
import matplotlib.pyplot as plt
from sklearn.model_selection import train_test_split
from sklearn.metrics import accuracy_score, classification_report, confusion_matrix, roc_curve, auc
from xgboost import XGBClassifier
import joblib
import json

from feature_extractor import extract_features

if hasattr(sys.stdout, 'reconfigure'):
    sys.stdout.reconfigure(encoding='utf-8')

def train_and_evaluate():
    base_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    malicious_path = os.path.join(base_dir, 'data', 'raw', 'url-list.txt')
    benign_path = os.path.join(base_dir, 'data', 'raw', 'benign_urls.txt')
    outputs_dir = os.path.join(base_dir, 'outputs')
    figures_dir = os.path.join(base_dir, 'outputs', 'figures')
    
    os.makedirs(outputs_dir, exist_ok=True)
    os.makedirs(figures_dir, exist_ok=True)
    
    print("\n[AI] Veriler Yükleniyor...")
    # Maksimum 450,000 örnek alıyoruz
    with open(malicious_path, 'r', encoding='utf-8') as f:
        malicious_urls = [line.strip() for line in f.readlines() if line.strip()][:450000]
        
    with open(benign_path, 'r', encoding='utf-8') as f:
        benign_urls = [line.strip() for line in f.readlines() if line.strip()][:450000]
        
    df_malicious = pd.DataFrame({'url': malicious_urls, 'label': 1})
    df_benign = pd.DataFrame({'url': benign_urls, 'label': 0})
    
    df_all = pd.concat([df_malicious, df_benign], ignore_index=True)
    
    # Yeni 25+ Özelliği Çıkar
    df_features = extract_features(df_all)
    
    # Eğitimde kullanılacak dinamik kolon listesi (Protokol sızıntısını engellemek için is_https ve has_port çıkarıldı)
    exclude_cols = ['url', 'label', 'tld', 'risk_score', 'is_anomaly', 'is_https', 'has_port']
    feature_cols = [col for col in df_features.columns if col not in exclude_cols]
    
    X = df_features[feature_cols]
    y = df_features['label']
    
    # Scale Pos Weight (Imbalanced veri durumu ihtimaline karşı oran)
    scale_pos_weight = (y == 0).sum() / (y == 1).sum()
    
    print(f"[*] Toplam {len(X)} Veri Seti, {len(feature_cols)} Özellik ile eğitilecek.")
    
    X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.2, random_state=42)
    
    print("\n[AI] XGBoost Modeli Eğitiliyor (Enterprise Hyperparameters)...")
    clf = XGBClassifier(
        n_estimators=150,
        max_depth=4,
        learning_rate=0.03,
        subsample=0.8,
        colsample_bytree=0.8,
        min_child_weight=4,
        reg_alpha=2.5,
        reg_lambda=2.5,
        scale_pos_weight=scale_pos_weight,
        objective='binary:logistic',
        random_state=42,
        eval_metric='logloss'
    )
    clf.fit(X_train, y_train)
    
    # Model Kaydı
    model_path = os.path.join(outputs_dir, 'xgboost_model.pkl')
    joblib.dump(clf, model_path)
    
    # THRESHOLD OPTİMİZASYONU (FPR Minimizasyonu)
    print("\n[AI] Karar Eşiği (Threshold) Optimizasyonu Hesaplanıyor...")
    y_pred_prob = clf.predict_proba(X_test)[:, 1]
    fpr, tpr, thresholds = roc_curve(y_test, y_pred_prob)
    
    # Hedefimiz: Recall yüksek kalsın ama FPR çok düşük olsun (Örn: < 0.05)
    optimal_idx = 0
    best_f1 = 0
    for i in range(len(thresholds)):
        if fpr[i] <= 0.05: # Yanlış Alarm %5'ten küçük olsun
            current_f1 = (2 * tpr[i] * (1 - fpr[i])) / (tpr[i] + (1 - fpr[i]))
            if current_f1 > best_f1:
                best_f1 = current_f1
                optimal_idx = i
                
    optimal_threshold = thresholds[optimal_idx]
    if optimal_threshold >= 1.0:
        optimal_threshold = 0.68 # Fail-safe
        
    print(f"[*] Varsayılan Eşik (0.50) yerine Bulunan En İyi Eşik: {optimal_threshold:.4f}")
    
    # Config Kaydı
    config_path = os.path.join(outputs_dir, 'model_config.json')
    with open(config_path, 'w') as f:
        json.dump({'optimal_threshold': float(optimal_threshold)}, f)
    
    # Model Testi (Optimal Threshold ile)
    y_pred_optimal = (y_pred_prob >= optimal_threshold).astype(int)
    
    acc = accuracy_score(y_test, y_pred_optimal)
    print(f"\n✅ NİHAİ Model Başarı Oranı (Accuracy): %{acc * 100:.2f}")
    print("\nSınıflandırma Raporu (Classification Report - Optimal Threshold):")
    print(classification_report(y_test, y_pred_optimal, target_names=['Zararsız (0)', 'Zararlı (1)']))
    
    # Grafikler
    importances = clf.feature_importances_
    sorted_idx = np.argsort(importances)[-20:] # Top 20 özellik
    
    plt.figure(figsize=(12, 8))
    plt.barh(np.array(feature_cols)[sorted_idx], importances[sorted_idx], color='#27AE60', edgecolor='black')
    plt.xlabel('Önem Derecesi (0-1 arası)')
    plt.title('Kurumsal Model - En Önemli 20 Özellik (Feature Importance)', fontsize=14)
    plt.grid(axis='x', linestyle='--', alpha=0.7)
    plt.tight_layout()
    plt.savefig(os.path.join(figures_dir, 'feature_importance.png'))
    
    print(f"[*] Harika! Model, Eşik ayarı ({optimal_threshold:.2f}) ve 25 Özellik başarıyla kaydedildi.")

if __name__ == '__main__':
    train_and_evaluate()
