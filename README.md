# Docker OCI Forensics

Công cụ phân tích các layer của Docker/OCI Image để tái dựng filesystem cuối, tìm các phiên bản file đã bị ghi đè hoặc xóa, và khôi phục nội dung cũ từ TAR layer.

## Yêu cầu

- Python 3.11 trở lên.
- Linux hoặc WSL Ubuntu.
- Skopeo: cần khi đọc image từ registry, Docker archive hoặc Docker Engine.
- Docker Engine và Docker CLI: chỉ cần khi dùng tùy chọn `--image`.

Cài đặt trên Ubuntu/WSL:

```bash
sudo apt update
sudo apt install -y python3 python3-venv python3-pip skopeo

cd /path/to/docker-oci-forensics
python3 -m venv .venv
source .venv/bin/activate
pip install -e .
```

Nếu dùng `--image`, cần cài Docker và bảo đảm lệnh `docker info` chạy được.

## Sử dụng

### 1. Phân tích OCI Layout

```bash
oci-analyzer analyze /path/to/oci-layout --platform linux/amd64
```

Lưu kết quả thành JSON:

```bash
mkdir -p output
oci-analyzer analyze /path/to/oci-layout --platform linux/amd64 --json output/analysis.json
```

Kết quả gồm thông tin layer, các phiên bản file không còn hiện hành, đường dẫn, nguyên nhân và SHA-256. Mỗi phiên bản có `version_id` để phục hồi.

### 2. Phân tích image từ registry hoặc Docker archive

```bash
# Image trên registry (cần Skopeo)
oci-analyzer analyze docker://docker.io/library/alpine:3.20 --platform linux/amd64

# Docker archive đã lưu trên máy (cần Skopeo)
oci-analyzer analyze image.tar --platform linux/amd64
```

### 3. Phân tích image có sẵn trong Docker Engine

```bash
# Image phải có sẵn trong Docker Engine
oci-analyzer analyze --image my-image:latest --platform linux/amd64 --json output/analysis.json
```

### 4. Khôi phục phiên bản file cũ

Lấy `version_id` từ kết quả `analyze`, ví dụ `L01:E002` (thay bằng ID thực tế):

```bash
oci-analyzer recover /path/to/oci-layout --platform linux/amd64 \
  --version-id L01:E002 --output output/recovered-file
```

Khôi phục từ Docker Engine:

```bash
oci-analyzer recover --image my-image:latest --platform linux/amd64 \
  --version-id L01:E002 --output output/recovered-file
```

Mặc định công cụ không ghi đè file đã tồn tại. Thêm `--overwrite` nếu muốn ghi đè.

## Lưu ý

- Công cụ đọc và phân tích image, không chạy container.
- Với OCI Layout, có thể dùng thêm `--ref` để chọn reference cụ thể.
- Một số media type hoặc TAR entry đặc biệt chưa được hỗ trợ.

