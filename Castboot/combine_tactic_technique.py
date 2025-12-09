# file: combine_tactic_technique.py
import argparse
import pandas as pd
import json


# ----------------- RULE-BASED -----------------
def apply_rule_based(tactic, technique_probs_row, technique_labels, mapping):
    """
    Chọn technique hợp lệ dựa theo tactic.
    Nếu mô hình predict technique nằm ngoài tactic -> chọn technique hợp lệ có prob cao nhất.
    """

    # Lấy danh sách technique hợp lệ cho tactic
    valid_list = mapping.get(tactic, [])

    # Nếu tactic không có trong mapping -> trả về raw predict
    if not valid_list:
        return None

    # Lấy index technique tương ứng với valid_list
    valid_indices = [
        technique_labels.index(t)
        for t in valid_list
        if t in technique_labels
    ]

    # Nếu không tìm được index -> fallback
    if not valid_indices:
        return None

    # Lấy xác suất của các technique hợp lệ
    valid_probs = technique_probs_row[valid_indices]

    # Chọn technique có xác suất cao nhất trong valid_list
    best_idx = valid_indices[valid_probs.argmax()]

    return technique_labels[best_idx]


# ----------------- MAIN PROCESS -----------------
def combine_files(tactic_file, technique_file, mapping_file, out_file):
    print("📥 Loading tactic file...")
    df_tac = pd.read_csv(tactic_file, low_memory=False)

    print("📥 Loading technique file...")
    df_tech = pd.read_csv(technique_file, low_memory=False)

    print("📥 Loading mapping...")
    with open(mapping_file, "r") as f:
        mapping = json.load(f)

    # Merge 2 file bằng event.id
    print("🔗 Merging tactic + technique using event.id ...")
    df = pd.merge(df_tac, df_tech, on="event.id", suffixes=("_tac", "_tech"))

    # Lấy probability vector từ file technique
    # Người dùng phải xuất prob đầy đủ trong file technique
    if "pred.threat.technique.conf" not in df.columns:
        print("⚠ Không tìm thấy prob trong file technique.")
        print("⚠ Hãy đảm bảo file `predict_technique_from_snort.py` có output predict_proba()")
        return

    # Load cột kỹ thuật đầy đủ nếu có
    if "all.technique.probs" in df.columns:
        df["all.technique.probs"] = df["all.technique.probs"].apply(lambda x: eval(x))

    # Nếu không có vector full probabilities, thì không dùng rule-based được
    else:
        print("⚠ Không có vector probability đầy đủ -> Rule-based sẽ bỏ qua.")
        df["pred.threat.technique.final"] = df["pred.threat.technique.name"]
        df.to_csv(out_file, index=False)
        print(f"✅ Saved: {out_file}")
        return

    # Lấy danh sách technique labels từ file technique
    labels = df["technique.labels"].iloc[0].split(",")

    print("🧠 Applying rule-based mapping tactic → technique ...")

    final_techniques = []

    for i, row in df.iterrows():
        tactic = row["pred.threat.tactic.name"]
        probs = row["all.technique.probs"]

        best = apply_rule_based(tactic, probs, labels, mapping)

        # fallback
        if best is None:
            best = row["pred.threat.technique.name"]

        final_techniques.append(best)

    df["pred.threat.technique.final"] = final_techniques

    print(f"💾 Saving final MITRE output → {out_file}")
    df.to_csv(out_file, index=False)

    print("🎉 Done! File MITRE Final has been created.")


# ----------------- CLI -----------------
if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Combine tactic + technique with rule-based MITRE mapping")
    parser.add_argument("--tactic", required=True, help="CSV file with predicted tactic")
    parser.add_argument("--technique", required=True, help="CSV file with predicted technique")
    parser.add_argument("--mapping", required=True, help="JSON tactic -> technique mapping file")
    parser.add_argument("--out", required=True, help="Final output CSV")

    args = parser.parse_args()

    combine_files(args.tactic, args.technique, args.mapping, args.out)
