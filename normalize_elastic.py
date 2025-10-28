#Lấy log từ Elasticsearch
from elasticsearch import Elasticsearch
import pandas as pd
from datetime import datetime

# --- Kết nối Elasticsearch ---
es = Elasticsearch("http://192.168.220.177:9200")  # thêm http_auth=("user", "pass") nếu cần

# --- Truy vấn log từ Filebeat ---
query = {
    "_source": [
        "@timestamp", "pkt_num", "src_ip", "dst_ip", "src_port", "dst_port",
        "proto", "pkt_len", "pkt_gen", "rule", "action", "dir", 
        "source", "tags", "msg", "class"
    ],
    "query": {
        "bool": {
            "must": [
                {"match": {"source": "snort"}}
            ]
        }
    }
}

# --- Lấy dữ liệu ---
resp = es.search(index="filebeat-*", body=query, size=10000)

# --- Chuẩn hóa dữ liệu ---
data = []
for hit in resp["hits"]["hits"]:
    src = hit["_source"]

    # Chuẩn hóa timestamp: 2025-10-27T08:30:50.630Z → 10/27-15:30:50.630000
    ts_raw = src.get("@timestamp", "")
    if ts_raw:
        try:
            dt = datetime.strptime(ts_raw, "%Y-%m-%dT%H:%M:%S.%fZ")
            ts_fmt = dt.strftime("%m/%d-%H:%M:%S.%f")[:-3]
        except Exception:
            ts_fmt = ts_raw
    else:
        ts_fmt = ""

    record = {
        "timestamp": ts_fmt,
        "pkt_num": src.get("pkt_num", ""),
        "src_ip": src.get("src_ip", ""),
        "dst_ip": src.get("dst_ip", ""),
        "src_port": src.get("src_port", 0),
        "dst_port": src.get("dst_port", 0),
        "proto": src.get("proto", ""),
        "pkt_len": src.get("pkt_len", ""),
        "pkt_gen": src.get("pkt_gen", "raw"),
        "rule": src.get("rule", ""),
        "action": src.get("action", ""),
        "dir": src.get("dir", ""),
        "source": src.get("source", ""),
       # "tags": ",".join(src.get("tags", [])) if isinstance(src.get("tags", []), list) else src.get("tags", ""),
        "msg": src.get("msg", ""),          # dùng để phân tích nội dung cảnh báo
        "class": src.get("class", "none")   # phân loại cảnh báo
    }
    data.append(record)

# --- Xuất ra DataFrame ---
df = pd.DataFrame(data)
df.drop_duplicates(inplace=True)

# --- Xuất ra file CSV ---
df.to_csv("snort_logs_normalized.csv", index=False, encoding="utf-8")
print(f"✅ Đã xuất {len(df)} log sang file snort_logs_normalized.csv (định dạng chuẩn AI)")
