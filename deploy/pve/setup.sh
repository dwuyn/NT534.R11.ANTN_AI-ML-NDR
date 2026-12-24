#!/bin/bash
# Bật NDR ba lớp trong CT 220. Chạy lại được: giữ mật khẩu cũ, tạo lại API key.
#
#   MODEL_ROOT=/data/models-live LLM_FILE=qwen.gguf ./setup.sh
set -euo pipefail
umask 077
cd "$(dirname "$0")"

if [ ! -s .env ]; then
    : "${MODEL_ROOT:?thư mục bundle đã duyệt (scan/, brute/, SHA256SUMS)}"
    : "${LLM_FILE:?tên file GGUF trong LLM_DIR}"
    cat > .env <<EOF
ELASTIC_PASSWORD=$(openssl rand -hex 16)
KIBANA_PASSWORD=$(openssl rand -hex 16)
KIBANA_KEY=$(openssl rand -hex 32)
KIBANA_BIND=${KIBANA_BIND:-0.0.0.0}
SENSOR_IFACE=${SENSOR_IFACE:-span0}
MODEL_ROOT=$MODEL_ROOT
SURICATA_SITE=${SURICATA_SITE:-/data/zeek-site}
SURICATA_RULES=${SURICATA_RULES:-/data/rules/20261212}
LLM_DIR=${LLM_DIR:-/data/llm}
LLM_FILE=$LLM_FILE
LLM_NAME=${LLM_NAME:-${LLM_FILE%.gguf}}
LLM_THREADS=${LLM_THREADS:-3}
EOF
fi
set -a
# shellcheck disable=SC1091
. ./.env
set +a
[ -s "$MODEL_ROOT/SHA256SUMS" ] || { echo "$MODEL_ROOT chưa có bundle đã duyệt" >&2; exit 1; }

docker compose up -d --wait elasticsearch redis

es() { # method path [json]
    printf 'user = "elastic:%s"\n' "$ELASTIC_PASSWORD" |
        docker compose exec -T elasticsearch curl -fsS -K - -X "$1" \
            -H 'Content-Type: application/json' "localhost:9200/$2" ${3:+-d "$3"}
}
api_key() { # name role_descriptors -> JSON của key mới, thu hồi key cũ cùng tên
    es DELETE _security/api_key "{\"name\":\"$1\",\"owner\":true}" >/dev/null 2>&1 || true
    es POST _security/api_key "{\"name\":\"$1\",\"role_descriptors\":{\"$1\":$2}}"
}

es POST _security/user/kibana_system/_password "{\"password\":\"$KIBANA_PASSWORD\"}" >/dev/null
es PUT _index_template/ndr '{"index_patterns":["ndr-*"],"template":{
  "settings":{"number_of_shards":1,"number_of_replicas":0},
  "mappings":{"properties":{
    "@timestamp":{"type":"date"},
    "record":{"type":"keyword","index":false,"doc_values":false},
    "source":{"properties":{"ip":{"type":"ip"}}},
    "destination":{"properties":{"ip":{"type":"ip"}}}}}}}' >/dev/null

# Worker chỉ đụng ndr-ml-{raw,detections,alerts,health}; triage chỉ đọc alert và rule.
write='"create_index","auto_configure","write","maintenance","read","view_index_metadata"'
key=$(api_key ndr-worker "{\"index\":[{\"names\":[\"ndr-ml-raw\",\"ndr-ml-detections\",\"ndr-ml-alerts\",\"ndr-ml-health\"],\"privileges\":[$write]}]}")
echo "NDR_ES_API_KEY=$(jq -r .encoded <<<"$key")" > .env.worker
key=$(api_key ndr-triage "{\"index\":[{\"names\":[\"ndr-ml-alerts\",\"ndr-rule-suricata\"],\"privileges\":[\"read\"]},{\"names\":[\"ndr-ml-triage\"],\"privileges\":[$write]}]}")
printf 'NDR_ES_URL=http://elasticsearch:9200\nNDR_ES_API_KEY=%s\n' "$(jq -r .encoded <<<"$key")" > .env.triage
key=$(api_key ndr-rules "{\"cluster\":[\"monitor\"],\"index\":[{\"names\":[\"ndr-rule-suricata\"],\"privileges\":[\"create_index\",\"auto_configure\",\"create_doc\",\"view_index_metadata\"]}]}")
echo "ES_API_KEY=$(jq -r '"\(.id):\(.api_key)"' <<<"$key")" > .env.rules

# Tạo sẵn index để worker, triage và tra cứu rule không báo lỗi khi chưa có dữ liệu.
for index in ndr-ml-raw ndr-ml-detections ndr-ml-alerts ndr-ml-health ndr-ml-triage ndr-rule-suricata; do
    es PUT "$index" >/dev/null 2>&1 || es GET "$index" >/dev/null
done

docker compose up -d --build

echo "Chờ Kibana..."
kibana() {
    printf 'user = "elastic:%s"\n' "$ELASTIC_PASSWORD" |
        docker compose exec -T kibana curl -fsS -K - -H 'kbn-xsrf: 1' -H 'Content-Type: application/json' "$@"
}
for _ in $(seq 1 60); do
    kibana localhost:5601/api/status >/dev/null 2>&1 && break
    sleep 5
done
for view in ndr-ml-alerts ndr-ml-triage ndr-ml-detections ndr-ml-health ndr-rule-suricata; do
    kibana -X POST localhost:5601/api/data_views/data_view \
        -d "{\"override\":true,\"data_view\":{\"id\":\"$view\",\"name\":\"$view\",\"title\":\"$view\",\"timeFieldName\":\"@timestamp\"}}" >/dev/null
done
docker compose ps --format 'table {{.Service}}\t{{.Status}}'
echo "Kibana: cổng 5601, user elastic, mật khẩu trong $(pwd)/.env"
