import pandas as pd
import json

print("Loading CSV...")
df = pd.read_csv(r"C:\AI_MITRE\archive\label_traffic.csv", low_memory=False)

# --- FEATURE GROUPS ---

flow_stats = [
    "Dur", "TotPkts", "TotBytes",
    "Mean", "StdDev", "Sum", "Min", "Max",
    "Rate", "SrcRate", "DstRate"
]

directional = [
    "SrcPkts", "DstPkts", "SrcBytes", "DstBytes"
]

proto_cols = [c for c in df.columns if c.startswith("Proto_")]
flag_cols  = [c for c in df.columns if c.startswith("Flgs_")]
state_cols = [c for c in df.columns if c.startswith("State_")]

# final feature list
selected_features = (
    ["Sport", "Dport"] + 
    flow_stats + 
    directional +
    proto_cols +
    flag_cols +
    state_cols
)

# Validate
missing = [c for c in selected_features if c not in df.columns]
if missing:
    print("❌ Missing:", missing)
    raise SystemExit()

print("Total sequences:", df["Seq"].nunique())

grouped = df.groupby("Seq")
sequences = []

for seq, group in grouped:

    group = group.sort_values("StartTime")  # correct ordering

    feature_list = []

    for _, row in group.iterrows():
        step = []

        for col in selected_features:
            val = row[col]

            # Convert bool → int
            if isinstance(val, bool):
                val = int(val)

            # NaN → 0
            if pd.isna(val):
                val = 0.0

            # Convert tất cả về float (đảm bảo không tạo Decimal)
            try:
                val = float(val)
            except:
                val = 0.0

            # Normalize ports (0-65535 → 0-1)
            if col in ["Sport", "Dport"]:
                val = val / 65535.0

            step.append(val)

        feature_list.append(step)

    # Take final attack lifecycle label
    label = group["Label_lifecycle"].iloc[-1]
    if pd.isna(label):
        label = "unknown"

    sequences.append({
        "seq_id": int(seq),
        "features": feature_list,
        "label": str(label)
    })

print("Saving JSON 1 sequences per line...")

with open("sequence_dataset.json", "w") as f:
    json.dump(sequences, f, indent=2)  # indent=2 → mỗi sequence 1 dòng đẹp

print("DONE ✅ File saved: sequence_dataset.json")
