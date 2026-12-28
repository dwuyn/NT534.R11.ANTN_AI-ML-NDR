#!/bin/bash
# Bật lớp ML và triage trên ML VM, dùng Elasticsearch đang có của NDR. Chạy lại được.
#
#   MODEL_ROOT=/opt/ndr/models-pve ./setup.sh
#
# Đổi model: chạy lại với MODEL_ROOT mới. Tạo lại API key Elasticsearch: xóa .env.worker và
# .env.triage rồi chạy lại. Đổi hoặc thêm API key LLM: xóa .env.llm rồi chạy lại.
set -euo pipefail
umask 077
cd "$(dirname "$0")"

if [ ! -s .env ]; then
    : "${MODEL_ROOT:?thư mục model đã duyệt (scan/, brute/, SHA256SUMS)}"
    cat > .env <<EOF
ES_URL=${ES_URL:-https://192.168.230.131:9200}
ES_CA=${ES_CA:-/etc/ndr/http_ca.crt}
MGMT_IP=${MGMT_IP:-192.168.230.133}
REDIS_PASSWORD=$(openssl rand -hex 16)
MODEL_ROOT=$MODEL_ROOT
COMPOSE_PROFILES=
EOF
elif [ -n "${MODEL_ROOT:-}" ]; then
    sed -i "s#^MODEL_ROOT=.*#MODEL_ROOT=$MODEL_ROOT#" .env
fi
set -a
# shellcheck disable=SC1091
. ./.env
set +a
[ -s "$MODEL_ROOT/SHA256SUMS" ] || { echo "$MODEL_ROOT chưa có model đã duyệt" >&2; exit 1; }
[ -s "$ES_CA" ] || { echo "Thiếu CA của Elasticsearch: $ES_CA" >&2; exit 1; }

# Key sai làm triage bỏ cuộc sau 5 lần thử mỗi alert, nên kiểm tra trước khi lưu.
llm_url=https://llm.sunnydev.qzz.io/v1
if [ ! -s .env.llm ]; then
    read -rsp "API key cho $llm_url (Enter để chạy không có triage): " llm_key || true
    echo
    if [ -n "$llm_key" ]; then
        [[ $llm_key =~ ^[A-Za-z0-9._~+/=-]+$ ]] || { echo "API key có ký tự lạ" >&2; exit 1; }
        printf 'header = "Authorization: Bearer %s"\n' "$llm_key" |
            curl -fsS -m 30 -K - -o /dev/null "$llm_url/models" ||
            { echo "Endpoint LLM từ chối key hoặc không truy cập được" >&2; exit 1; }
        echo "NDR_LLM_API_KEY=$llm_key" > .env.llm
    fi
fi
COMPOSE_PROFILES=$([ -s .env.llm ] && echo triage || true)
export COMPOSE_PROFILES
sed -i "s#^COMPOSE_PROFILES=.*#COMPOSE_PROFILES=$COMPOSE_PROFILES#" .env

if [ ! -s .env.worker ] || [ ! -s .env.triage ]; then
    # Chỉ dùng để tạo template, index, role và API key; không được lưu lại.
    [ -n "${ELASTIC_PASSWORD:-}" ] || { read -rsp "Mật khẩu user elastic của $ES_URL: " ELASTIC_PASSWORD; echo; }
    es() { # method path [json]
        printf 'user = "elastic:%s"\n' "$ELASTIC_PASSWORD" |
            curl -fsS --cacert "$ES_CA" -K - -X "$1" \
                -H 'Content-Type: application/json' "$ES_URL/$2" ${3:+-d "$3"}
    }
    api_key() { # name index_privileges -> dòng biến môi trường; thu hồi key cũ cùng tên
        es DELETE _security/api_key "{\"name\":\"$1\",\"owner\":true}" >/dev/null 2>&1 || true
        local key
        key=$(es POST _security/api_key "{\"name\":\"$1\",\"role_descriptors\":{\"$1\":{\"index\":$2}}}")
        echo "NDR_ES_API_KEY=$(jq -er .encoded <<<"$key")"
    }
    es GET _security/_authenticate >/dev/null

    # Chỉ khớp ndr-ml-*, không chạm filebeat-* hay index khác của NDR.
    es PUT _index_template/ndr-ml '{"index_patterns":["ndr-ml-*"],"template":{
      "settings":{"number_of_shards":1,"number_of_replicas":0},
      "mappings":{"properties":{
        "@timestamp":{"type":"date"},
        "record":{"type":"keyword","index":false,"doc_values":false},
        "source":{"properties":{"ip":{"type":"ip"}}},
        "destination":{"properties":{"ip":{"type":"ip"}}}}}}}' >/dev/null
    # Tạo sẵn index để worker và triage không báo lỗi khi chưa có dữ liệu.
    for index in ndr-ml-raw ndr-ml-detections ndr-ml-alerts ndr-ml-health ndr-ml-triage; do
        es PUT "$index" >/dev/null 2>&1 || es GET "$index" >/dev/null
    done
    es PUT _security/role/ndr_ml_analyst \
        '{"indices":[{"names":["ndr-ml-*"],"privileges":["read","view_index_metadata"]}]}' >/dev/null

    # Worker không ghi được bản triage; triage không sửa được alert.
    write='["create_index","auto_configure","write","maintenance","read","view_index_metadata"]'
    api_key ndr-ml-worker "[{\"names\":[\"ndr-ml-raw\",\"ndr-ml-detections\",\"ndr-ml-alerts\",\"ndr-ml-health\"],\"privileges\":$write}]" > .env.worker
    api_key ndr-ml-triage "[{\"names\":[\"ndr-ml-alerts\",\"ndr-ml-raw\"],\"privileges\":[\"read\"]},{\"names\":[\"ndr-ml-triage\"],\"privileges\":$write}]" > .env.triage
fi

docker compose up -d --build --remove-orphans
if [ -z "$COMPOSE_PROFILES" ]; then
    # Tắt profile không dừng container triage đã chạy từ lần trước.
    docker compose --profile triage rm -sf triage >/dev/null 2>&1
    echo "Chưa có API key LLM: alert vẫn ra, không có bản triage."
fi
docker compose ps --format 'table {{.Service}}\t{{.Status}}'
echo "Mật khẩu Redis cho Filebeat trên sensor: dòng REDIS_PASSWORD trong $(pwd)/.env"
