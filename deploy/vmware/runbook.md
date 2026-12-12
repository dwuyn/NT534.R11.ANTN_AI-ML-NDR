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
| `response-policy-snippet.toml` | Bon playbook alert-only + variant blocking comment (opt-in) |

## 1. Kich thuoc VM va mang

- 4 vCPU, 8 GB RAM, 100 GB SSD (worker bi gioi han 6 GB, Redis + OS phan con lai).
- Ubuntu 22.04/24.04, MGMT `192.168.230.133`, bat NTP (log dung thoi gian su kien).
- Redis chi nghe loopback (mac dinh) hoac MGMT co firewall (thay the); khong
  mo 6379 ra LAN/WAN.

## 2. Cai Docker, lay repo

```bash
sudo apt-get update && sudo apt-get install -y git curl jq ca-certificates
curl -fsSL https://get.docker.com | sudo sh
sudo usermod -aG docker "$USER" && newgrp docker
curl -LsSf https://astral.sh/uv/install.sh | sh

# Thu muc lam viec thuoc user van hanh de `uv run` ghi duoc
sudo install -d -o "$USER" /opt/ndr
git clone <repo-url> /opt/ndr/src
cd /opt/ndr/src
git checkout <tag-hoac-commit-ban-giao>
uv sync --frozen
```

## 3. Cau hinh `/etc/ndr`

```bash
sudo install -d -m 0755 /etc/ndr
install -d -m 0755 /opt/ndr/models /opt/ndr/state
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

### 3.1 Model bundle (`models-public/` bi gitignore, khong nam trong git clone)

**Cach uu tien (A)** - model dich duoc train/recalibrate tren workstation
(cung feature set, benign cua mang dich) roi copy sang VM:

```bash
# tren workstation
uv run ndr lab-train --runs <benign-runs> --splits configs/lab-splits.json --out models-target
# hoac recalibrate tung detector tu models-public nhu muc 5
scp -r models-target/. user@192.168.230.133:/opt/ndr/models/
ssh user@192.168.230.133 'cd /opt/ndr/models && sha256sum -c SHA256SUMS'
```

**Cach B** - recalibrate tren VM (muc 5): copy bundle public lam input va
kiem tra checksum truoc khi dung:

```bash
# tren workstation
scp -r models-public user@192.168.230.133:/opt/ndr/
ssh user@192.168.230.133 'cd /opt/ndr/models-public && sha256sum -c SHA256SUMS'
```

Khong co `models-public/` tren VM thi buoc recalibrate o muc 5 se
`FileNotFoundError`; khong co `SHA256SUMS` dung thi worker tu choi khoi dong.

## 4. Build image

```bash
cd /opt/ndr/src/deploy/vmware
docker compose build
```

Build context la `../..` (root repo), dung `Dockerfile` co san; image chi chua
code, model duoc mount read-only tu `/opt/ndr/models`.

## 5. Benign 3 ngay va recalibrate (Cach B; BAT BUOC truoc khi start worker)

Worker tu choi model co `calibration_source != "target"`; model public phai
duoc recalibrate tren benign cua mang dich. Bo qua muc nay neu da chon cach A
o 3.1 (model dich copy tu workstation).

1. Thu >= 3 ngay benign. Zeek xoay vong moi gio
   (`/opt/zeek/logs/<YYYY-MM-DD>/conn.HH:MM:SS-HH:MM:SS.log.gz`), con
   `prepare_lab_runs` chi mo dung ten `conn.log`/`conn.log.gz`. Vi vay phai
   giai nen va noi tung loai log cua moi ngay thanh mot file:

   ```bash
   for d in 2026-12-01 2026-12-02 2026-12-03; do
     out=/opt/ndr/benign-raw/$d
     install -d "$out"
     for t in conn dns ssh ftp http files ssl intel smb_mapping smb_files dce_rpc notice; do
       for f in /opt/zeek/logs/$d/$t.*.log.gz; do
         [ -e "$f" ] && zcat "$f" >> "$out/$t.log"
       done
     done
     # Suricata: dung cac file xoay vong cua dung ngay (ten tuy cau hinh logrotate)
     for f in /var/log/suricata/eve.*.json.gz /var/log/suricata/archive/eve.*.json.gz; do
       [ -e "$f" ] && zcat "$f" >> "$out/eve.json"
     done
   done
   ```

   Kiem tra moi ngay co du `conn.log` va `eve.json` khac rong truoc khi sang
   buoc 2 (`wc -l /opt/ndr/benign-raw/<ngay>/*.log`).

2. Khai bao manifest (moi ngay mot run `benign`):

   ```bash
   tee /opt/ndr/benign-manifest.json >/dev/null <<'JSON'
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

**Mac dinh (chay duoc ngay): Filebeat thu hai tren ML VM.** Compose publish
`127.0.0.1:6379:6379` va config Filebeat giu
`hosts: ["127.0.0.1:6379"]`. Log sensor phai co san tren ML VM tai dung cac
path trong config (`/opt/zeek/logs/current`, `/var/log/suricata/eve.json`),
vi du qua rsync dinh ky hoac mount read-only tu sensor. Khong can sua gi.

**Thay the: Filebeat thu hai tren sensor .130** (topology goc). Phai doi ca
ba noi:

1. `filebeat-ndr-ml.yml`: `hosts: ["192.168.230.133:6379"]`.
2. `docker-compose.yml`: mapping redis thanh `"0.0.0.0:6379:6379"` de nghe
   tren MGMT, roi `docker compose up -d redis`.
3. Chi mo firewall cho IP sensor:

   ```bash
   sudo ufw allow from 192.168.230.130 to any port 6379 proto tcp
   ```

- **Khong dung TLS cho Redis**: pham vi ban giao khong co TLS. Redis chi nghe
  loopback (mac dinh) hoac MGMT noi bo co firewall (thay the); khong expose
  6379 ra LAN/WAN. Neu can TLS, do la thay doi ngoai pham vi va phai sua ca
  Filebeat lan `NDR_REDIS_URL`.

## 8. Import Kibana rule

File nay la payload Detection Engine day du (moi tactic la mot entry `threat`
voi `tactic` object, dung schema Kibana), POST truc tiep:

```bash
cd /opt/ndr/src/deploy/vmware
curl -sS -k -u "elastic:$ELASTIC_PASSWORD" \
  -H 'kbn-xsrf: true' -H 'elastic-api-version: 2023-10-31' \
  -H 'Content-Type: application/json' \
  -X POST https://192.168.230.131:5601/api/detection_engine/rules \
  --data-binary @kibana-rule-ndr-ml.json | jq '{id, rule_id, name, enabled}'
```

Rule da ton tai (HTTP 409) thi PUT cung endpoint. Rule query
`ndr.risk >= 60` tren `ndr-ml-alerts` (alert doc luu `ndr.risk`, khong co
truong top-level `risk`), interval/throttle 1 phut, lookback 5 phut. Rule mang
tag `ndr-alert-only` (khong phai tag auto-block): `response.py` chi fetch alert
co mot trong ba tag `ndr-auto-block`, `ndr-auto-block-dst`, `ndr-alert-only`,
nen thieu tag nay thi khong playbook nao (ke ca alert-only) chay.

Bon playbook trong muc 9 khop theo `rule_id`, nen rule tong
`ndr-ml-high-risk` chua du. Tao them bon rule theo kich ban (cung payload,
loc `ndr.scenario`, van alert-only):

```bash
while IFS=: read -r id scenario name; do
  jq --arg id "$id" --arg scenario "$scenario" --arg name "$name" \
    '.rule_id = $id | .name = $name
     | .query = ("ndr.risk >= 60 and ndr.scenario: \"" + $scenario + "\"")' \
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
MAP
```

Khong tao du bon rule thi alert van vao Kibana nhung `response` khong khop
playbook nao (an toan, khong tu block). Tag auto-block chi duoc gan trong
variant opt-in o muc 9:

```bash
# CHI khi da lam du 4 buoc bat blocking o muc 9, gan tag cho dung rule:
#   source block: jq '.tags += ["ndr-auto-block"]'   /tmp/$id.json
#   c2 dest block: jq '.tags += ["ndr-auto-block-dst"]' /tmp/ndr-ml-c2-beaconing.json
# roi PUT /api/detection_engine/rules (kem "id" cua rule da tao).
```

Heartbeat: tao them mot Kibana **stack rule** (khong phai Detection Engine)
tren index `ndr-ml-health`, dieu kien `count < 1` trong 5 phut gan nhat de bao
khi worker mat heartbeat (spec §6). Rule Detection Engine o tren chi lo alert.

## 9. Them playbook response

Backup roi noi snippet vao `/etc/ndr/response-policy.toml` cua response worker
tren ELK VM (khong thay cac playbook cu). Bon entry dang bat deu la
`status = "alert_only"`, khong co `direction`, `max_age = 180` va
`action = "Isolate"`, nen qua duoc validation cua `cases_worker.py`; noi them
khong lam `ndr-cases` dung:

```bash
sudo cp /etc/ndr/response-policy.toml /etc/ndr/response-policy.toml.bak
sudo tee -a /etc/ndr/response-policy.toml < deploy/vmware/response-policy-snippet.toml
sudo systemctl restart ndr-response ndr-cases
```

Mac dinh khong co auto-block:

- **Khong co playbook dns_tunneling** (R54). Alert DNS khong khop playbook nao
  thi `response.py` ket thuc `alert_only`; resolver noi bo `10.77.0.30` khong
  bao gio bi block.
- Rule Kibana mac dinh khong mang tag `ndr-auto-block`/`ndr-auto-block-dst`,
  nen `response.py` tinh `direction = None` va moi alert la alert_only.

Bat blocking (chi khi thuc su can) - lam du bon buoc:

1. Bo playbook alert_only tuong ung khoi policy, roi bo comment variant
   `*-block` cung ten. `cases_worker.py` tu choi hai playbook trung `rule`,
   nen khong the giu ca hai.
2. Dien `source_ip` + `asset` that tu inventory cho `BlockPeerIP`; `asset`
   phai co trong `[assets.*]` va cho phep action do.
3. Gan tag vao rule Kibana tuong ung: `ndr-auto-block` cho block nguon,
   `ndr-auto-block-dst` chi cho c2. Khong co tag thi `response.py` van
   alert_only du playbook la `blocked`.
4. Voi c2 block dich: them `10.77.0.30` vao `WHITELIST_IPS` cua
   `response/response.py` truoc khi bat. `decide_dst` co ton trong
   `WHITELIST_IPS`/`WHITELIST_NETS` (`response.py:57-76,138`); thieu muc nay
   thi alert DNS/C2 gop co the chan resolver khi no nam trong
   `destination.ip`. Tuyet doi khong bat blocking cho dns_tunneling.

`severity = "high"` trong playbook khop rule ML (severity high); sua rule
sang severity khac thi phai sua playbook theo.

## 10. Smoke check

```bash
cd /opt/ndr/src/deploy/vmware
docker compose ps
docker compose exec redis redis-cli LLEN ndr:raw
docker compose exec redis redis-cli LLEN ndr:processing   # nho va giam dan
docker compose logs --tail=50 worker
sudo systemctl status ndr-response ndr-cases             # khong restart-loop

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

# 4) Xoa TAT CA rule Kibana ndr-ml-* (ke ca bon rule theo kich ban neu co)
for id in $(curl -sS -k -u "elastic:$ELASTIC_PASSWORD" \
  "https://192.168.230.131:5601/api/detection_engine/rules/_find?per_page=100" \
  | jq -r '.data[] | select(.rule_id | startswith("ndr-ml-")) | .rule_id'); do
  curl -sS -k -u "elastic:$ELASTIC_PASSWORD" -X DELETE \
    "https://192.168.230.131:5601/api/detection_engine/rules?rule_id=$id" \
    -H 'kbn-xsrf: true'
done

# 5) Khoi phuc response policy va restart response worker
sudo cp /etc/ndr/response-policy.toml.bak /etc/ndr/response-policy.toml
sudo systemctl restart ndr-response ndr-cases
```

Muon xoa ca du lieu Redis: `docker volume rm vmware_redis-data` (ten volume
theo thu muc compose). Model da recalibrate nam o `/opt/ndr/models`, xoa thu
cong neu khong dung lai.
