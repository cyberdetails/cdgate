<p align="center">
  <img src="docs/img/logo.svg" alt="cdgate, CyberDetails bağımlılık kapısı" width="420">
</p>

<p align="center"><a href="README.md">English</a> | <b>Türkçe</b></p>

# cdgate

Projenizin bağımlılıklarında yüzlerce CVE çıkar. `cdgate` bunlardan hangilerinin
gerçekten saldırılarda kullanıldığını söyler, build'i yalnızca onlar için
durdurur ve hangi sürüme yükseltmeniz gerektiğini gösterir.

![cdgate scan çıktısı](docs/img/screenshot.png)

*Gerçek çıktı: on eski Python paketi olan bir test servisinde `cdgate scan .`*

## Video

<a href="https://www.youtube.com/watch?v=EGh15u_YHGI"><img src="docs/img/video-tr.png" alt="Video: CyberDetails Gate ile CI/CD Pipeline'ını Güvene Al" width="640"></a>

[CyberDetails Gate ile CI/CD Pipeline'ını Güvene Al](https://www.youtube.com/watch?v=EGh15u_YHGI)
(1:48): kurulum, pipeline'a ekleme, sonuçları görme.
[English video](https://www.youtube.com/watch?v=p4mLJFHlF50).

> **Durum: önizleme.** Hazır derlenmiş dosya henüz yok; Go ile kurulur.

## Kurulum

[Go](https://go.dev/dl/) 1.22 veya daha yenisi gerekir.

```sh
go install github.com/cyberdetails/cdgate/cmd/cdgate@latest
```

Ya da kaynaktan derleyin:

```sh
git clone https://github.com/cyberdetails/cdgate
cd cdgate
go build -trimpath -o cdgate ./cmd/cdgate
```

Hesap ya da anahtar gerekmez. Bilgisayarınıza veritabanı inmez: `cdgate`
CyberDetails API'sine çevrimiçi sorar.

## Projeme nasıl eklerim?

Proje klasöründe çalıştırın:

```sh
cdgate scan .
```

Kilit dosyalarınızı okur (`package-lock.json`, `requirements.txt`, `go.mod`,
`Cargo.lock`, `composer.lock`, `Gemfile.lock` ve diğerleri) ve üç şey yazar:
neyin **engellendiği** (BLOCKED), neye **bakmanız gerektiği** (REVIEW) ve
**yükseltme planı** (UPGRADE PLAN).

Diğer girdiler:

```sh
docker save -o image.tar myapp:latest
cdgate image image.tar        # container imajı
cdgate sbom bom.cdx.json      # CycloneDX ya da SPDX SBOM
```

## Trivy ile nasıl kullanırım?

Zaten Trivy (ya da Grype) kullanıyorsanız bırakmayın. JSON raporunu `cdgate`'ya
verin; bulguları sıralar ve build'in durup durmayacağına karar verir.

```sh
trivy fs --format json --output trivy.json .
cdgate gate trivy.json
```

Bu kullanımda bilgisayarınızdan yalnızca CVE numaraları çıkar.

Çalıştırıcıda Go yok mu? Aynı kapı bağımlılığı olmayan tek bir Python dosyası
olarak da var (Python 3.8+):

```sh
curl -fsSLO https://raw.githubusercontent.com/cyberdetails/cdgate/main/cd_sca_gate.py
python3 cd_sca_gate.py trivy.json
```

CI'da adresteki `main` yerine bir commit numarası yazın.

## CI/CD'ye nasıl eklerim?

Bütün entegrasyon çıkış kodudur:

| Çıkış kodu | Anlamı |
|---|---|
| 0 | geçti |
| 1 | engellendi: en az bir bulgu kuralınıza takıldı |
| 2 | kontrol çalışmadı ya da eksik kaldı (asla sessizce "geçti" demez) |

**GitHub Actions**: `.github/workflows/dependency-gate.yml` olarak kaydedin:

```yaml
name: Dependency gate
on: [push, pull_request]
permissions:
  contents: read
jobs:
  cdgate:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-go@v5
        with:
          go-version: stable
      - run: go install github.com/cyberdetails/cdgate/cmd/cdgate@latest
      - run: cdgate scan .
```

**Aynı işte Trivy ile**: son adımın yerine şunları yazın:

```yaml
      - run: docker run --rm -v "$PWD:/w" ghcr.io/aquasecurity/trivy:0.76.2 fs --quiet --format json -o /w/trivy.json /w
      - run: cdgate gate trivy.json
```

**GitLab CI**: `.gitlab-ci.yml` dosyasına ekleyin:

```yaml
dependency-gate:
  image: golang:1.22
  script:
    - go install github.com/cyberdetails/cdgate/cmd/cdgate@latest
    - cdgate scan .
```

**Diğer CI araçları** (Jenkins, Bitbucket, Azure DevOps): Go kurulu bir işte
aynı iki komutu çalıştırın:

```sh
go install github.com/cyberdetails/cdgate/cmd/cdgate@latest
cdgate scan .
```

## Build'i ne durdursun?

```sh
cdgate scan . --block-at high
```

| `--block-at` | Build'i durduran |
|---|---|
| `cisa_kev` | yalnızca CISA KEV listesi |
| `known_exploited` (varsayılan) | saldırılarda kullanıldığı bilinen açıklar |
| `high` | yukarıdakiler ve yüksek riskliler (yüksek puan, yüksek EPSS, hazır exploit modülü) |
| `never` | hiçbir şey: yalnızca rapor |

## İncelediğim bir açığı nasıl kabul ederim?

Bazı açıklar bugün düzeltilemez (henüz yamalı sürüm yoktur) ya da sizi
etkilemez (açıklı fonksiyon hiç çağrılmıyordur). Bunları cdgate'i çalıştırdığınız
klasördeki `.cdgateignore` dosyasına gerekçesiyle ve isterseniz bitiş tarihiyle
yazın:

```
# kimlik         paketle sınırla (isteğe bağlı)   gerekçe (zorunlu)                          bitiş (isteğe bağlı)
CVE-2021-23337   package=lodash   reason="template() never receives user input"   expires=2027-03-31
```

![istisna dosyası ve uyarı modu ile cdgate](docs/img/exceptions.png)

- Açık artık build'i durdurmaz ama rapordan kaybolmaz: `ACCEPTED` bölümünde
  gerekçesi ve bitiş tarihiyle görünür.
- Bitiş tarihi geçince istisna kendiliğinden düşer ve cdgate açığın yeniden
  sayıldığını yazar. Hiçbir açığa uymayan satırlar da raporlanır.
- Gerekçesiz ya da bozuk bir satır taramayı durdurur (exit 2).
- Başka bir dosya için: `--ignore-file yol/dosya`.

### Build'i durdurmadan yalnızca uyarı

```sh
cdgate scan . --mode warn
```

`--mode warn` aynı raporu basar, `RESULT: WARN` ile ve exit 0 ile biter.
Yeni eklenen bir kapı, build'i durdurmaya başlamadan önce bir süre böyle
izlenebilir. Çalışamayan bir tarama yine exit 2 verir.

## Bilgisayarınızdan ne çıkar?

- `scan`, `sbom`: her paketin ekosistemi, adı ve sürümü.
- `image`: aynısı; RPM paketlerinde mimari, Red Hat ve CentOS imajlarında
  ayrıca imajın içerik kümeleri ve container NVR bilgisi
  ([ayrıntı](docs/reference.md#what-leaves-your-machine)).
- `gate`: yalnızca CVE numaraları.
- Asla: dosya yolları, repo adları, makine adları, kendi projelerinizin
  adları.

API ücretsizdir. Anahtarsız kullanım IP adresi başına sınırlıdır; daha yüksek
sınır için ücretsiz anahtarınızı `CD_API_KEY` ortam değişkenine koyun.

## Devamı

- Tam başvuru belgesi (İngilizce; bütün girdiler, kural ayrıntıları, API,
  doğruluk): [docs/reference.md](docs/reference.md)
- Tarayıcıda deneyin: <https://cyberdetails.org/sca/check>
- CyberDetails arşivindeki bulgular, kanıtı gösteren CVE sayfasına bağlanır;
  örneğin [CVE-2021-44228](https://cyberdetails.org/cve/CVE-2021-44228)
  (Log4Shell) ya da [CVE-2024-3094](https://cyberdetails.org/cve/CVE-2024-3094)
  (xz arka kapısı).
- Lisans: [Apache-2.0](LICENSE)
