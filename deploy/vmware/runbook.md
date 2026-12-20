# Runbook: NDR ML tren VMware (ML VM 192.168.230.133)

> **Goi lab-v3 cu.** Cac buoc ben duoi khong trien khai [thiet ke ba lop](../../docs/superpowers/specs/2026-12-21-ndr-three-layer-design.md). Dung [handoff ML-only](./ml-only-handoff.md) thay vi model, rule Kibana va response policy cua goi nay.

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
| `response-policy-snippet.toml` | Mau playbook DA COMMENT; khong co entry active (mac dinh) |
| `response-policy-optin.toml` | Vi du blocking active (opt-in, phai dien placeholder + tag) |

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

### 3.1 Model bundle (`models-lab-v3/` tu pipeline lab PVE)

Worker chi chap nhan model co `calibration_source == "target"`, nen bundle
nguon tu pipeline lab-v3 **buoc 5 (recalibrate tren benign cua mang dich) la
bat buoc**. Day la duong trien khai duy nhat.

Duong duy nhat: tao split manifest tu corpus roi train bundle `models-lab-v3`
kem `SHA256SUMS`; copy sang VM, verify, roi moi recalibrate:

```bash
# tren may train (PVE/workstation), trong repo
uv run ndr split-v3 --runs data/lab-v3 \
  --variants configs/lab-v3-splits.json --out data/lab-v3/splits.json
uv run ndr lab-train --runs data/lab-v3 \
  --splits data/lab-v3/splits.json --out models-lab-v3

tar -C . -czf models-lab-v3.tgz models-lab-v3
scp models-lab-v3.tgz user@192.168.230.133:/opt/ndr/
ssh user@192.168.230.133 'cd /opt/ndr && tar xzf models-lab-v3.tgz \
  && rm -rf models-raw && mv models-lab-v3 models-raw \
  && cd models-raw && sha256sum -c SHA256SUMS'
```

Muc 5 doc tu `/opt/ndr/models-raw/<key>`, ghi ra `/opt/ndr/models-target/<key>`,
roi copy sang `/opt/ndr/models` (mount `/models` cua compose). Khong co bundle
nguon thi recalibrate se `FileNotFoundError`; khong co `SHA256SUMS` dung thi
worker tu choi khoi dong.

## 4. Build image

```bash
cd /opt/ndr/src/deploy/vmware
docker compose build
```

Build context la `../..` (root repo), dung `Dockerfile` co san; image chi chua
code, model duoc mount read-only tu `/opt/ndr/models`.

## 5. Benign 3 ngay va recalibrate (BAT BUOC tren moi duong)

Worker tu choi model co `calibration_source != "target"`. Model lab-v3 copy
sang VM (muc 3.1) deu phai qua `ndr recalibrate` tren benign cua mang dich;
khong co duong nao bo qua buoc nay.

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
     # Suricata: gop MOI file xoay vong (ten tuy cau hinh; snapshot khong co
     # logrotate config). prepare_lab_runs tu loc theo cua so thoi gian va
     # dedup uid, nen dua ca file vao tung ngay la an toan.
     for f in /var/log/suricata/eve.json \
              /var/log/suricata/eve.json.[0-9]* \
              /var/log/suricata/eve.json-*; do
       [ -e "$f" ] || continue
       case "$f" in
         *.gz) zcat "$f" >> "$out/eve.json" ;;
         *) cat "$f" >> "$out/eve.json" ;;
       esac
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
   SRC=/opt/ndr/models-raw
   # Bundle co the thieu detector (vd lab-v3 khong co malware); bo qua thu muc
   # khong ton tai thay vi doi hoi du bay model.
   for key in anomaly scan brute malware beacon lateral dns; do
     [ -d "$SRC/$key" ] || { echo "skip $key (not in bundle)"; continue; }
     uv run ndr recalibrate \
       --model "$SRC/$key" \
       --runs /opt/ndr/benign-runs/benign-day* \
       --out /opt/ndr/models-target/$key \
       --fp-budget 1
   done
   ```

5. Copy model dich vao mount cua compose, sinh lai `SHA256SUMS` goc va kiem
   tra guard:

   ```bash
   rsync -a /opt/ndr/models-target/ /opt/ndr/models/
   cd /opt/ndr/models
   find . -type f ! -name SHA256SUMS | LC_ALL=C sort | xargs sha256sum > SHA256SUMS
   jq -r '.training.calibration_source' ./*/metadata.json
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

**Thay the: Filebeat thu hai tren sensor .130** (topology goc). Khong bao gio
bind wildcard (Docker publish truoc ufw nen se mo 6379 ra moi noi). Bind
dung IP MGMT va chan bang DOCKER-USER:

1. `filebeat-ndr-ml.yml`: `hosts: ["192.168.230.133:6379"]`.
2. `docker-compose.yml`: mapping redis thanh `"192.168.230.133:6379:6379"`,
   roi `docker compose up -d redis`.
3. Chi tren sensor-host path: cai `iptables-persistent` de giu rule qua
   reboot. Tren Ubuntu 24.04 goi nay xung dot voi ufw, nen chi cai khi dung
   DOCKER-USER:

   ```bash
   sudo apt-get install -y iptables-persistent
   ```

4. Bind dung IP MGMT va chan bang DOCKER-USER. Phai co `-i <mgmt_if>`:
   thieu interface, br_netfilter dua traffic worker->redis qua chain FORWARD
   va rule DROP se cat luon compose network. Mot rule duy nhat, mien tru
   sensor:

   ```bash
   MGMT_IF=$(ip -o -4 addr show | awk '$4 ~ /^192\.168\.230\./ {print $2; exit}')
   if [ -z "$MGMT_IF" ]; then
     echo "khong tim thay interface MGMT, kiem tra 'ip addr' roi chay lai"
   else
     sudo iptables -I DOCKER-USER -i "$MGMT_IF" ! -s 192.168.230.130 \
       -p tcp --dport 6379 -j DROP
     sudo netfilter-persistent save
   fi
   ```

   Ufw mot minh khong du: Docker publish truoc ufw va traffic vao container
   di qua DOCKER-USER/FORWARD, nen phai chan o day.

- **Khong dung TLS cho Redis**: pham vi ban giao khong co TLS. Redis chi nghe
  loopback (mac dinh) hoac dung IP MGMT + firewall/DOCKER-USER (thay the);
  khong bao gio wildcard bind. Neu can TLS, do la thay doi ngoai pham vi va
  phai sua ca Filebeat lan `NDR_REDIS_URL`.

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
truong top-level `risk`), interval/throttle 1 phut, lookback 5 phut, va
`timestamp_override = event.ingested`: rule dung thoi diem nap alert thay vi
`@timestamp` cua alert. Worker phai ghi `event.ingested` vao alert doc
(`ndr/stream/sink.py::alert_doc`); document chua co truong nay thi Kibana quay
lai `@timestamp`, rule van chay nhung thoi diem co the tre hon.

**Chon mot che do rule, khong tao dong thoi.** Mac dinh chi tao rule tong
`ndr-ml-high-risk`; no mang tag `ndr-alert-only` (khong phai tag auto-block):
`response.py` chi fetch alert co mot trong ba tag `ndr-auto-block`,
`ndr-auto-block-dst`, `ndr-alert-only`, nen thieu tag nay thi khong playbook
nao (ke ca alert-only) chay.

Bon rule theo kich ban chi tao khi da bat playbook opt-in o muc 9 (playbook
khop theo `rule_id`); khi do **xoa rule tong truoc** de alert khong nhan doi.
Cung payload, loc `ndr.scenario`, van alert-only:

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

Heartbeat: file `kibana-rule-ndr-ml-health.json` la payload Kibana Alerting
(`.index-threshold`, khong phai Detection Engine) cho index `ndr-ml-health`:
`count < 1` tren cua so 5 phut theo `@timestamp`, schedule 1 phut - bao khi
worker mat heartbeat (spec §6). POST vao endpoint alerting:

```bash
curl -sS -k -u "elastic:$ELASTIC_PASSWORD" \
  -H 'kbn-xsrf: true' \
  -H 'Content-Type: application/json' \
  -X POST https://192.168.230.131:5601/api/alerting/rule \
  --data-binary @kibana-rule-ndr-ml-health.json | jq '{id, name, enabled}'
```

## 9. Them playbook response (mac dinh: khong lam gi)

`response-policy-snippet.toml` khong co playbook active: moi entry deu comment.
Khong append file nay cung duoc; alert ML van vao Kibana/Cases va khong co
action nao duoc xep hang. Rule mang tag `ndr-alert-only` (mot trong ba tag
`response.py` fetch) va khong co tag auto-block, nen `response.py` ghi
case/notification voi `direction = None`, `status = alert_only`; khong block,
khong isolate bat cu thu gi.

**Mail volume (R58):** `response.py` gui mot mail cho moi alert ML duoc fetch;
`max_signals = 100` va `from = now-5m` cua rule gioi han so mail moi lan chay.
Khoi dau nen nang query len `ndr.risk >= 80`, chi ha ve 60 khi da tin cay.

Khong co playbook cho dns_tunneling: alert DNS khong khop playbook nao nen
luon alert_only. Resolver noi bo cua mang dich (VMware `192.168.85.2`) da nam
trong `WHITELIST_IPS` nen khong bao gio bi block; chi lab PVE moi phai them
resolver `10.77.0.30` (xem muc 9, buoc 4).

### Bat blocking (opt-in, chi khi thuc su can)

Dung `response-policy-optin.toml` (active examples), khong dung snippet. Chon
kieu theo nguon tan cong:

| entry | nguon | status | action | tag rule |
|---|---|---|---|---|
| `bruteforce-wan` | WAN `192.168.85.x` | `blocked` | `BlockPeerIP` | `ndr-auto-block` |
| `lan-scan-endpoint` | LAN (bi whitelist) | `alert_only` | `BlockPeerIP` (endpoint victim) | `ndr-alert-only` |
| `lateral-endpoint` | LAN (bi whitelist) | `alert_only` | `BlockPeerIP` (endpoint victim) | `ndr-alert-only` |
| `c2-block` | dich C2/exfil | `blocked` | `Isolate` | `ndr-auto-block-dst` |

- WAN source (`192.168.85.x`): `decide()` chi block khi source ngoai
  `WHITELIST_IPS/NETS`; playbook `blocked` + `direction = "source"`, tag
  `ndr-auto-block`.
- LAN endpoint (`192.168.217.0/24` bi whitelist nen pfSense luon tra
  alert_only): playbook `alert_only`, `asset` inventory, **khong co
  `direction`**; tag `ndr-alert-only`; `cases_worker` cho endpoint (victim)
  chan IP nguon.
- c2/exfil destination: `Isolate` + `direction = "destination"`, **khong co
  `source_ip`** va khong co `asset`; tag `ndr-auto-block-dst`.

1. Backup policy, roi copy DUNG entry can bat vao
   `/etc/ndr/response-policy.toml`. Khong append ca file neu policy da co entry
   trung `rule` (`cases_worker.py` tu choi rule trung), va khong giu ca ban
   alert-only lan ban blocking cua cung rule.

   ```bash
   sudo cp /etc/ndr/response-policy.toml /etc/ndr/response-policy.toml.bak
   ```
2. Voi `BlockPeerIP` (WAN + hai LAN endpoint): dien `source_ip` co dinh theo
   inventory + `asset` co trong `[assets.*]` (asset phai cho phep action).
   WAN co `direction = "source"`, LAN endpoint khong co `direction`.
   `c2-block` (action `Isolate`) khong co `source_ip` lan `asset`.
3. Gan tag vao rule Kibana tuong ung theo bang tren. Khong co tag thi
   `response.py` van alert_only du playbook la `blocked`.
4. Resolver VMware `192.168.85.2` da nam trong `WHITELIST_IPS` cua
   `response/response.py`, khong phai them. Chi khi chay lab PVE moi them
   resolver lab `10.77.0.30` vao `WHITELIST_IPS` truoc khi bat C2. `decide_dst`
   co ton trong `WHITELIST_IPS`/`WHITELIST_NETS` (`response.py:57-76,138`);
   thieu muc nay thi alert DNS/C2 gop co the chan resolver khi no nam trong
   `destination.ip`. Tuyet doi khong bat blocking cho dns_tunneling.
5. Giu `max_age = 180`, roi restart:

   ```bash
   sudo systemctl restart ndr-response ndr-cases
   ```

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
- Kibana: rule `ndr-ml-high-risk` (hoac bo bon rule theo kich ban, khong ca
  hai) bat, lan chay gan nhat thanh cong; rule `NDR - ML heartbeat missing`
  bat; chay mot test alert (benign + tan cong thu) va xac nhan `ndr.risk` co
  trong document.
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

# 4b) Xoa rule Alerting heartbeat (tag ndr-ml)
for id in $(curl -sS -k -u "elastic:$ELASTIC_PASSWORD" \
  "https://192.168.230.131:5601/api/alerting/rules/_find?per_page=100" \
  | jq -r '.data[] | select((.tags // []) | index("ndr-ml")) | .id'); do
  curl -sS -k -u "elastic:$ELASTIC_PASSWORD" -X DELETE \
    "https://192.168.230.131:5601/api/alerting/rule/$id" \
    -H 'kbn-xsrf: true'
done

# 5) Khoi phuc response policy va restart response worker
sudo cp /etc/ndr/response-policy.toml.bak /etc/ndr/response-policy.toml
sudo systemctl restart ndr-response ndr-cases
```

Muon xoa ca du lieu Redis: `docker volume rm vmware_redis-data` (ten volume
theo thu muc compose). Model da recalibrate nam o `/opt/ndr/models`, xoa thu
cong neu khong dung lai.
