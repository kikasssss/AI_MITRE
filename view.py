import os
import pandas as pd

# ======== 1) THƯ MỤC CHỨA NHIỀU FILE CSV ========
DATA_DIR = "data"   # đổi tên nếu thư mục của bạn khác

# ======== 2) ĐỌC TẤT CẢ FILE CSV ========
all_files = [os.path.join(DATA_DIR, f) 
             for f in os.listdir(DATA_DIR) 
             if f.endswith(".csv")]

if not all_files:
    raise SystemExit("❌ Không tìm thấy file CSV nào trong thư mục!")

dfs = []
for file in all_files:
    try:
        df = pd.read_csv(file, low_memory=False)
        df.columns = df.columns.str.strip()  # chuẩn hóa tên cột
        dfs.append(df)
        print(f"✅ Loaded: {file} ({df.shape[0]} rows)")
    except Exception as e:
        print(f"⚠️ Lỗi khi đọc {file}: {e}")

# ======== 3) GHÉP TẤT CẢ FILE LẠI ========
df_all = pd.concat(dfs, ignore_index=True)
print(f"\n📊 Tổng cộng: {df_all.shape[0]} dòng sau khi gộp\n")

# ======== 4) XÁC ĐỊNH CỘT TACTIC & TECHNIQUE ========
tac_candidates = ["threat.tactic.name", "label_tactic", "tactic"]
tech_candidates = ["threat.technique.name", "label_technique", "technique"]

# Tìm cột tactic
tac_col = next((c for c in tac_candidates if c in df_all.columns), None)
if not tac_col:
    raise SystemExit("❌ Không tìm thấy cột tactic!")

# Tìm cột technique
tech_col = next((c for c in tech_candidates if c in df_all.columns), None)
if not tech_col:
    raise SystemExit("❌ Không tìm thấy cột technique!")

print(f"📌 Dùng cột tactic: {tac_col}")
print(f"📌 Dùng cột technique: {tech_col}\n")

# ======== 5) LOẠI BỎ GIÁ TRỊ RỖNG ========
df_valid = df_all[df_all[tac_col].notna() & df_all[tech_col].notna()]

# ======== 6) THỐNG KÊ CẶP TACTIC – TECHNIQUE ========
pair_counts = (
    df_valid.groupby([tac_col, tech_col])
            .size()
            .reset_index(name="count")
            .sort_values("count", ascending=False)
)

print("📊 DANH SÁCH CẶP TACTIC – TECHNIQUE:")
print(pair_counts)

# ======== 7) LƯU RA CSV ========
pair_counts.to_csv("tactic_technique_pair_counts.csv", index=False)
print("\n✅ Đã lưu file: tactic_technique_pair_counts.csv")
