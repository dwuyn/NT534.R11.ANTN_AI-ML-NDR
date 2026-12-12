# Runbook: NDR ML tren VMware (ML VM 192.168.230.133)

Tai lieu nay huong dan trien khai goi `deploy/vmware/` cho phia teammate:
Filebeat thu hai -> Redis `ndr:raw` -> worker `ndr stream` -> Elasticsearch,
kem rule Kibana va playbook response cho alert ML. Cac thanh phan dang chay
(Filebeat -> ES, rule NDR cu, response worker cu) khong bi thay doi.

| File | Dich |
|---|---|
| `filebeat-ndr-ml.yml` | Filebeat thu hai: Zeek + Suricata -> Redis list `ndr:raw` |
| `docker-compose.yml` | Redis 7 (appendonly) + worker `ndr stream` tren ML VM |
| `stream.example.toml` | Mau `/etc/ndr/stream.toml` (redis, ES, index, model root) |
| `kibana-rule-ndr-ml.json` | Payload Detection Engine: rule `ndr-ml-high-risk` |
| `response-policy-snippet.toml` | Nam playbook `ndr-ml-*` them vao policy cua teammate |

## 1. Kich thuoc VM va mang

- 4 vCPU, 8 GB RAM, 100 GB SSD (worker bi gioi han 6 GB, Redis + OS phan con lai).
- Ubuntu 22.04/24.04, MGMT `192.168.230.133`, bat NTP (log dung thoi gian su kien).
- VM chi mo port 6379 trong MGMT; khong mo ra LAN/WAN.

## 2. Cai Docker, lay repo

```bash
sudo apt-get update && sudo apt-get install -y git curl jq ca-certificates
curl -fsSL https://get.docker.com | sudo sh
sudo usermod -aG docker "$USER" && newgrp docker
curl -LsSf https://astral.sh/uv/install.sh | sh

sudo git clone <repo-url> /opt/ndr/src
sudo chown -R "$USER": /opt/ndr/src
cd /opt/ndr/src
sudo git checkout <tag-hoac-commit-ban-giao>
uv sync --frozen
```

## 3. Cau hinh `/etc/ndr`

```bash
sudo install -d /etc/ndr /opt/ndr/models /opt/ndr/state
sudo install -m 0640 deploy/vmware/stream.example.toml /etc/ndr/stream.toml
sudo install -m 0644 /path/to/http_ca.crt /etc/ndr/http_ca.crt
sudo tee /etc/ndr/stream.env >/dev/null <<'EOF'
NDR_ES_URL=https://192.168.230.131:9200
NDR_ES_API_KEY=<least-privilege-ndr-ml-writer-key>
EOF
sudo chmod 600 /etc/ndr/stream.env
```

`stream.toml` giu `model_root = "/models"`, `workdir = "/var/lib/ndr-stream"`,
ba index `ndr-ml-detections`, `ndr-ml-alerts`, `ndr-ml-health`. Moi bien
`NDR_*` trong `stream.env` deu ghi de file TOML (worker doc ca hai).

## 4. Build image

```bash
cd /opt/ndr/src/deploy/vmware
docker compose build
```

Build context la `../..` (root repo), dung `Dockerfile` co san; image chi chua
code, model duoc mount read-only tu `/opt/ndr/models`.

## 5. Benign 3 ngay va recalibrate (BAT BUOC truoc khi start worker)

Worker tu choi model co `calibration_source != "target"`; model public phai
duoc recalibrate tren benign cua mang dich.

1. Thu >= 3 ngay benign. Tren sensor, log xoay vong nam o
   `/opt/zeek/logs/<YYYY-MM-DD>/`; Suricata luu `/var/log/suricata/eve.json`.
   Tao mot thu muc raw cho moi ngay gom log Zeek cua ngay do + `eve.json`:

   ```bash
   for d in 2026-12-01 2026-12-02 2026-12-03; do
     sudo mkdir -p /opt/ndr/benign-raw/$d
     sudo cp -a /opt/zeek/logs/$d/. /opt/ndr/benign-raw/$d/
     sudo cp /var/log/suricata/eve.json /opt/ndr/benign-raw/$d/
   done
   ```

2. Khai bao manifest (moi ngay mot run `benign`):

   ```bash
   sudo tee /opt/ndr/benign-manifest.json >/dev/null <<'JSON'
   [
     {"schema_version":"1.0","run_id":"benign-day1","scenario":"benign","kind":"benign","variant":"default","start_ts":"2026-12-01T00:00:00Z","end_ts":"2026-12-02T00:00:00Z","tool":"none"},
     {"schema_version":"1.0","run_id":"benign-day2","scenario":"benign","kind":"benign","variant":"default","start_ts":"2026-12-02T00:00:00Z","end_ts":"2026-12-03T00:00:00Z","tool":"none"},
     {"schema_version":"1.0","run_id":"benign-day3","scenario":"benign","kind":"benign","variant":"default","start_ts":"2026-12-03T00:00:00Z","end_ts":"2026-12-04T00:00:00Z","tool":"none"}
   ]
   JSON
   ```

3. Chia log thanh run dir (D2 can >= 2 run benign):

   ```bash
   cd /opt/ndr/src
   uv run ndr lab-prep \
     --raw /opt/ndr/benign-raw/2026-12-01 \
     --raw /opt/ndr/benign-raw/2026-12-02 \
     --raw /opt/ndr/benign-raw/2026-12-03 \
     --manifest /opt/ndr/benign-manifest.json \
     --out /opt/ndr/benign-runs
   ```

4. Recalibrate tung detector (D2/D5 dung lai baseline tu benign dich):

   ```bash
   cd /opt/ndr/src
   for key in anomaly scan brute malware beacon lateral dns; do
     uv run ndr recalibrate \
       --model models-public/$key \
       --runs /opt/ndr/benign-runs/benign-day* \
       --out /opt/ndr/models/$key \
       --fp-budget 1
   done
   ```

5. Sinh lai `SHA256SUMS` goc va kiem tra guard:

   ```bash
   cd /opt/ndr/models
   find . -type f ! -name SHA256SUMS | LC_ALL=C sort | xargs sha256sum > SHA256SUMS
   jq -r '.training.calibration_source' /opt/ndr/models/*/metadata.json
   # tat ca phai la "target"
   ```

## 6. Chay Redis va worker

```bash
cd /opt/ndr/src/deploy/vmware
docker compose up -d
docker compose ps
docker compose logs -f worker
```

Log worker phai hien model version va khong co loi guard
(`calibration_source`, `feature_set_version`, `SHA256SUMS`). Worker doc
`ndr:raw` -> `ndr:processing` (LMOVE), xoa sau khi ghi ES (at-least-once);
spool JSONL nam trong `/opt/ndr/state` (mount `/var/lib/ndr-stream`) nen restart
khong mat detection.

## 7. Filebeat thu hai

Filebeat thu hai phai co config, registry, data, log va queue rieng de khong
dam vao pipeline Filebeat -> ES dang chay.

```bash
sudo install -m 0640 deploy/vmware/filebeat-ndr-ml.yml /etc/filebeat/filebeat-ndr-ml.yml
sudo install -d /var/lib/filebeat-ndr-ml/registry /var/lib/filebeat-ndr-ml/queue
sudo install -d /var/log/filebeat-ndr-ml

# Unit rieng, KHONG sua filebeat.service cua pipeline cu
sudo cp /lib/systemd/system/filebeat.service /etc/systemd/system/filebeat-ndr-ml.service
sudo systemctl edit filebeat-ndr-ml
```

Noi dung drop-in:

```ini
[Service]
ExecStart=
ExecStart=/usr/share/filebeat/bin/filebeat --environment systemd \
  -c /etc/filebeat/filebeat-ndr-ml.yml \
  --path.data /var/lib/filebeat-ndr-ml \
  --path.logs /var/log/filebeat-ndr-ml
```

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now filebeat-ndr-ml
sudo filebeat test output -c /etc/filebeat/filebeat-ndr-ml.yml
sudo systemctl status filebeat        # pipeline cu van chay
```

### Redis va vi tri Filebeat thu hai

- Mac dinh compose chi publish `127.0.0.1:6379:6379`: Filebeat thu hai phai
  chay **tren ML VM**, doc log sensor qua thu muc duoc dong bo/mount read-only
  tai dung cac path trong config (`/opt/zeek/logs/current`, `/var/log/suricata/eve.json`).
- Neu Filebeat thu hai chay **tren sensor .130** (topology goc), doi mapping
  trong `docker-compose.yml` thanh `"192.168.230.133:6379:6379"` va chi mo
  firewall cho IP sensor:

  ```bash
  sudo ufw allow from 192.168.230.130 to any port 6379 proto tcp
  cd /opt/ndr/src/deploy/vmware && docker compose up -d redis
  ```

- **Khong dung TLS cho Redis**: pham vi ban giao khong co TLS; Redis chi nghe
  loopback hoac MGMT noi bo va duoc gioi han firewall. Khong expose 6379 ra
  LAN/WAN. Neu can TLS, do la thay doi ngoai pham vi va phai sua ca Filebeat
  lan `NDR_REDIS_URL`.

## 8. Import Kibana rule

Truong `mitre` trong JSON la ban tom tat tai lieu; Kibana Detection Engine tu
choi field la, nen bo no truoc khi POST (payload that su la `threat`):

```bash
cd /opt/ndr/src/deploy/vmware
jq 'del(.mitre)' kibana-rule-ndr-ml.json > /tmp/ndr-ml-rule.json

curl -sS -k -u "elastic:$ELASTIC_PASSWORD" \
  -H 'kbn-xsrf: true' -H 'elastic-api-version: 2023-10-31' \
  -H 'Content-Type: application/json' \
  -X POST https://192.168.230.131:5601/api/detection_engine/rules \
  --data-binary @/tmp/ndr-ml-rule.json | jq '{id, rule_id, name, enabled}'
```

Rule da ton tai (HTTP 409) thi PUT cung endpoint. Rule query
`ndr.risk >= 60` tren `ndr-ml-alerts` (alert doc luu `ndr.risk`, khong co
truong top-level `risk`), interval/throttle 1 phut, lookback 5 phut.

Nam playbook trong muc 9 khop theo `rule_id`, nen chi rule `ndr-ml-high-risk`
la chua du de auto-response chay. Tao them nam rule theo kich ban (cung payload,
loc `ndr.scenario`) neu muon tung playbook hoat dong:

```bash
while IFS=: read -r id scenario name; do
  jq --arg id "$id" --arg scenario "$scenario" --arg name "$name" \
    '.rule_id = $id | .name = $name
     | .query = ("ndr.risk >= 60 and ndr.scenario: \"" + $scenario + "\"")
     | del(.mitre)' \
    kibana-rule-ndr-ml.json > /tmp/$id.json
  curl -sS -k -u "elastic:$ELASTIC_PASSWORD" \
    -H 'kbn-xsrf: true' -H 'elastic-api-version: 2023-10-31' \
    -H 'Content-Type: application/json' \
    -X POST https://192.168.230.131:5601/api/detection_engine/rules \
    --data-binary @/tmp/$id.json | jq -r '.rule_id // .message'
done <<'MAP'
ndr-ml-lan-scan:port_scan:NDR - ML port scan
ndr-ml-bruteforce:brute_force:NDR - ML brute force
ndr-ml-c2-beaconing:c2_beaconing:NDR - ML C2 beaconing
ndr-ml-lateral:lateral_movement:NDR - ML lateral movement
ndr-ml-dns-tunnel:dns_tunneling:NDR - ML DNS tunneling
MAP
```

Khong tao du nam rule thi chi giu rule tong `ndr-ml-high-risk`: alert van vao
Kibana nhung `response` khong khop playbook nao (an toan, khong tu block).

Heartbeat: tao them mot Kibana **stack rule** (khong phai Detection Engine)
tren index `ndr-ml-health`, dieu kien `count < 1` trong 5 phut gan nhat de bao
khi worker mat heartbeat (spec §6). Rule Detection Engine o tren chi lo alert.

## 9. Them playbook response

Backup roi noi snippet vao `/etc/ndr/response-policy.toml` cua response worker
tren ELK VM (khong thay cac playbook cu):

```bash
sudo cp /etc/ndr/response-policy.toml /etc/ndr/response-policy.toml.bak
sudo tee -a /etc/ndr/response-policy.toml < deploy/vmware/response-policy-snippet.toml
sudo systemctl restart ndr-response ndr-cases
```

Luu y truoc khi bat auto-block:

- **dns-tunnel la alert-only (R53)**: `status = "alert_only"`,
  `direction = "none"`, khong block. Alert DNS da gop co the mang resolver noi
  bo `10.77.0.30` lam `destination.ip`; block se gay su co DNS toan lab.
- **c2 chi block dich khi `destination.ip != "10.77.0.30"`**. `response.py`
  khong co hook allowlist theo IP dich, nen nguoi van hanh phai kiem tra alert
  (hoac khong bat playbook c2) truoc khi cho phep block; tuyet doi khong block
  resolver.
- Ban `response/cases_worker.py` snapshot feb2ed5 gioi han `max_age <= 180` va
  chi chap nhan `action` la `Isolate`/`BlockPeerIP`. Neu worker chua cap nhat
  R53, ha `max_age` ve 180 va tam bo playbook dns-tunnel khoi file; alert ML
  van vao Kibana, chi khong co hanh dong response.
- Playbook `BlockPeerIP` con doi `source_ip` co dinh + `asset` co trong
  `[assets.*]`; bo sung theo inventory cua teammate truoc khi bat.

## 10. Smoke check

```bash
cd /opt/ndr/src/deploy/vmware
docker compose ps
redis-cli -h 127.0.0.1 LLEN ndr:raw
redis-cli -h 127.0.0.1 LLEN ndr:processing        # phai nho va giam dan
docker compose logs --tail=50 worker

curl -sS -k -u "elastic:$ELASTIC_PASSWORD" \
  "https://192.168.230.131:9200/_cat/indices/ndr-ml-*?v"
curl -sS -k -u "elastic:$ELASTIC_PASSWORD" \
  "https://192.168.230.131:9200/ndr-ml-health/_search?size=1&sort=@timestamp:desc" \
  | jq '.hits.hits[0]._source | {host, events, lag_sec, rebuild_ok, model_versions}'
curl -sS -k -u "elastic:$ELASTIC_PASSWORD" \
  "https://192.168.230.131:9200/ndr-ml-alerts/_count"
```

- `_cat/indices/ndr-ml-*` phai co du ba index.
- Heartbeat moi nhat < 60 s, `rebuild_ok = true`, `model_versions` du detector.
- Kibana: rule `ndr-ml-high-risk` bat, lan chay gan nhat thanh cong; chay mot
  test alert (benign + tan cong thu) va xac nhan `ndr.risk` co trong document.
- Redis: `ndr:processing` khong tang lien tuc (neu tang, xem log worker/ES).

## 11. Rollback

Rollback khong dung den Filebeat -> ES, rule NDR cu hay response cu.

```bash
# 1) Dung Filebeat thu hai
sudo systemctl disable --now filebeat-ndr-ml
sudo rm -f /etc/systemd/system/filebeat-ndr-ml.service
sudo rm -rf /etc/systemd/system/filebeat-ndr-ml.service.d
sudo systemctl daemon-reload

# 2) Dung Redis + worker (giu volume neu con can dieu tra)
cd /opt/ndr/src/deploy/vmware
docker compose down

# 3) Xoa index ML
curl -sS -k -u "elastic:$ELASTIC_PASSWORD" -X DELETE \
  "https://192.168.230.131:9200/ndr-ml-alerts,ndr-ml-detections,ndr-ml-health"

# 4) Xoa rule Kibana
curl -sS -k -u "elastic:$ELASTIC_PASSWORD" -X DELETE \
  "https://192.168.230.131:5601/api/detection_engine/rules?rule_id=ndr-ml-high-risk" \
  -H 'kbn-xsrf: true'

# 5) Khoi phuc response policy va restart response worker
sudo cp /etc/ndr/response-policy.toml.bak /etc/ndr/response-policy.toml
sudo systemctl restart ndr-response ndr-cases
```

Muon xoa ca du lieu Redis: `docker volume rm vmware_redis-data` (ten volume
theo thu muc compose). Model da recalibrate nam o `/opt/ndr/models`, xoa thu
cong neu khong dung lai.
