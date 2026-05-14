import os
import glob
import pandas as pd
import numpy as np
import tensorflow as tf
from sklearn.preprocessing import StandardScaler
from sklearn.model_selection import train_test_split
from sklearn.metrics import classification_report
from sklearn.utils.class_weight import compute_class_weight
import joblib
import warnings

# ─── SUPPRESS NOISE ───────────────────────────────────────────────────────────
os.environ['TF_CPP_MIN_LOG_LEVEL'] = '3'
os.environ['CUDA_VISIBLE_DEVICES'] = ''
warnings.filterwarnings('ignore')
tf.get_logger().setLevel('ERROR')

# ─── CONFIGURATION ────────────────────────────────────────────────────────────
DATA_PATHS = [
    "/home/ysn/Downloads/GeneratedLabelledFlows",
    "/home/ysn/Downloads/MachineLearningCSV"
]
CSV_PATTERN   = "*.csv"
CHUNK_SIZE    = 500_000
SAMPLE_RATIO  = 0.4
RANDOM_STATE  = 42
TEST_SIZE     = 0.2
MODEL_OUT     = "ids_model.keras"   # .h5 is deprecated in Keras 3
SCALER_OUT    = "scaler.pkl"
FEATURES_OUT  = "features.pkl"

# ─── FEATURES THAT CAN BE DERIVED FROM SURICATA EVE.JSON ─────────────────────
# Keep ONLY columns that the live detector can actually compute so the model
# receives the same feature vector at inference time.
LIVE_EXTRACTABLE_FEATURES = [
    "Flow Duration",
    "Total Fwd Packets",
    "Total Backward Packets",
    "Total Length of Fwd Packets",
    "Total Length of Bwd Packets",
    "Fwd Packet Length Max",
    "Fwd Packet Length Min",
    "Fwd Packet Length Mean",
    "Bwd Packet Length Max",
    "Bwd Packet Length Min",
    "Bwd Packet Length Mean",
    "Flow Bytes/s",
    "Flow Packets/s",
    "Flow IAT Mean",
    "Flow IAT Std",
    "Fwd IAT Total",
    "Fwd IAT Mean",
    "Bwd IAT Total",
    "Bwd IAT Mean",
    "Fwd Header Length",
    "Bwd Header Length",
    "Fwd Packets/s",
    "Bwd Packets/s",
    "Packet Length Mean",
    "Packet Length Std",
    "Packet Length Variance",
    "FIN Flag Count",
    "SYN Flag Count",
    "RST Flag Count",
    "PSH Flag Count",
    "ACK Flag Count",
    "URG Flag Count",
    "Average Packet Size",
    "Avg Fwd Segment Size",
    "Avg Bwd Segment Size",
    "Init_Win_bytes_forward",
    "Init_Win_bytes_backward",
    "act_data_pkt_fwd",
    "min_seg_size_forward",
]


# ─── DATA LOADING ─────────────────────────────────────────────────────────────
def load_data() -> pd.DataFrame:
    dfs = []
    for data_path in DATA_PATHS:
        for file_path in glob.glob(os.path.join(data_path, CSV_PATTERN)):
            print(f"  📂 {os.path.basename(file_path)}")
            try:
                for chunk in pd.read_csv(
                    file_path,
                    chunksize=CHUNK_SIZE,
                    on_bad_lines='skip',
                    low_memory=False
                ):
                    chunk.columns = chunk.columns.str.strip()
                    if 'Label' not in chunk.columns:
                        print(f"     ⚠️  No 'Label' column — skipping")
                        continue
                    dfs.append(chunk.sample(frac=SAMPLE_RATIO, random_state=RANDOM_STATE))
            except Exception as e:
                print(f"     ❌ Error: {e}")

    if not dfs:
        raise ValueError("No valid CSV data found.")
    return pd.concat(dfs, ignore_index=True)


# ─── PREPROCESSING ────────────────────────────────────────────────────────────
def preprocess(df: pd.DataFrame):
    # Binary label: BENIGN → 0, everything else → 1
    df['Label'] = (
        df['Label'].astype(str).str.upper()
        .apply(lambda x: 0 if 'BENIGN' in x else 1)
    )

    # Keep only features the live detector can reproduce
    available = [c for c in LIVE_EXTRACTABLE_FEATURES if c in df.columns]
    missing   = set(LIVE_EXTRACTABLE_FEATURES) - set(available)
    if missing:
        print(f"  ⚠️  {len(missing)} features not found in dataset and will be skipped:")
        for m in sorted(missing):
            print(f"       - {m}")

    cols = available + ['Label']
    df   = df[cols].replace([np.inf, -np.inf], np.nan).dropna()

    print(f"  → {len(df):,} rows  |  {len(available)} features retained")
    return df, available


# ─── MODEL ────────────────────────────────────────────────────────────────────
def build_model(n_features: int) -> tf.keras.Model:
    model = tf.keras.Sequential([
        tf.keras.layers.Input(shape=(n_features,)),
        tf.keras.layers.Dense(128, activation='relu'),
        tf.keras.layers.BatchNormalization(),
        tf.keras.layers.Dropout(0.3),
        tf.keras.layers.Dense(64, activation='relu'),
        tf.keras.layers.BatchNormalization(),
        tf.keras.layers.Dropout(0.2),
        tf.keras.layers.Dense(32, activation='relu'),
        tf.keras.layers.Dense(1, activation='sigmoid'),
    ])
    model.compile(
        optimizer='adam',
        loss='binary_crossentropy',
        metrics=[
            'accuracy',
            tf.keras.metrics.Precision(name='precision'),
            tf.keras.metrics.Recall(name='recall'),
            tf.keras.metrics.AUC(name='auc'),
        ]
    )
    return model


# ─── MAIN ─────────────────────────────────────────────────────────────────────
def main():
    print("\n" + "═"*55)
    print("   IDS TRAINING PIPELINE  —  CICIDS2017")
    print("═"*55 + "\n")

    # 1. Load
    print("🔍 Loading data ...")
    raw = load_data()
    print(f"  ✅ {len(raw):,} rows × {raw.shape[1]} columns\n")

    # 2. Preprocess
    print("🧹 Preprocessing ...")
    df, feature_names = preprocess(raw)

    X = df.drop(columns=['Label']).values
    y = df['Label'].values

    # 3. Scaler + feature list
    scaler   = StandardScaler()
    X_scaled = scaler.fit_transform(X)
    joblib.dump(scaler,        SCALER_OUT)
    joblib.dump(feature_names, FEATURES_OUT)
    print(f"\n  💾 Saved {SCALER_OUT}  |  {FEATURES_OUT}")

    # 4. Split
    X_train, X_test, y_train, y_test = train_test_split(
        X_scaled, y, test_size=TEST_SIZE, random_state=RANDOM_STATE, stratify=y
    )

    # 5. Class weights (handle imbalance — CICIDS2017 is ~80 % BENIGN)
    weights = compute_class_weight('balanced', classes=np.unique(y_train), y=y_train)
    class_weight = dict(enumerate(weights))
    print(f"\n  ⚖️  Class weights: {class_weight}")

    # 6. Build + train
    print("\n🤖 Building model ...")
    model = build_model(X_train.shape[1])
    model.summary()

    callbacks = [
        tf.keras.callbacks.EarlyStopping(
            monitor='val_auc', patience=4, restore_best_weights=True, mode='max'
        ),
        tf.keras.callbacks.ReduceLROnPlateau(
            monitor='val_loss', factor=0.5, patience=2, verbose=1
        ),
        tf.keras.callbacks.ModelCheckpoint(
            MODEL_OUT, monitor='val_auc', save_best_only=True, mode='max', verbose=1
        ),
    ]

    print("\n🏋️  Training ...")
    model.fit(
        X_train, y_train,
        epochs=50,              # early stopping will halt it
        batch_size=512,
        validation_split=0.2,
        class_weight=class_weight,
        callbacks=callbacks,
        verbose=1,
    )

    # 7. Evaluate
    print("\n📊 Evaluation on test set ...")
    y_pred = (model.predict(X_test, verbose=0) > 0.5).astype(int)
    print(classification_report(y_test, y_pred, target_names=['BENIGN', 'ATTACK']))

    print(f"\n✅  Model saved → {MODEL_OUT}")
    print("✅  Done!\n")


if __name__ == "__main__":
    main()
