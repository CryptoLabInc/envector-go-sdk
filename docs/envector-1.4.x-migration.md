# envector-go-sdk: enVector 1.4.x 대응 마이그레이션 마스터 문서

본 문서는 현 1.2.2 호환 코드베이스를 1.4.x 전용으로 전환하기 위한
결정사항, 변경 범위, 작업 항목을 한곳에 모은 단일 진실 소스다.
구현 PR은 이 문서를 기준으로 진행하며, 인터뷰를 통해 확정된 결정은
이미 본문에 반영되어 있다. `TBD` 마커가 붙은 항목은 작업 시작 시점에
정보가 확보되는 대로 본문을 갱신한다.

## 1. 배경 & 목적

- 현 코드베이스는 enVector 1.2.2 서버 / pyenvector 1.2.2 키 envelope /
  libevi `evi-crypto abac91d9` pin 에 맞춰져 있다.
- 1.4.x 에서는 proto 스키마, libevi enum, 키 envelope, 그리고 권장
  preset/eval_mode 페어가 변경되었다. 또한 Rune 사용처에서는 인덱스
  모드를 `IVF_VCT` 로 고정하여 운영하기로 결정되었다.
- Go SDK 는 항상 *최소지원* 을 원칙으로 한다. pyenvector 의 모든 기능을
  따라가지 않고 Rune 이 필요로 하는 기능만 추출해 노출한다.

## 2. Scope & Non-goals

### Scope

- enVector 1.4.x 서버에 대한 동작 보장.
- libevi 새 버전으로 재pin (커밋 ref: §11 참고).
- proto/es2 · proto/es2e 를 1.4.x v2 스키마로 갈아끼움.
- 키 파일을 pyenvector 1.4.x envelope 와 binary 호환되도록 변경
  (read/write 모두 1.4.x 만 지원).
- 인덱스 모드 고정점을 `IndexType = IVF_VCT` / `SearchType = IPOnly` /
  cipher index / plain query 로 변경 (사용자 비노출, 내부 상수).
- eval_mode + preset 페어를 `mms32` + `IVF_VCT` 로 내부 고정. 사용자
  API 표면에서 `EvalMode` 와 `Preset` 관련 옵션·타입·상수를 모두 제거.
- IVF_VCT 채택에 따른 신규 책임: create_index 시 centroid 업로드,
  평문 insert 시 centroid_idx 매칭 (자동/명시 정책은 §4.5/§10 TBD).
  search 는 클라이언트에 centroid 가 필요 없음 (서버 내부 처리).

### Non-goals

- 1.2.2 서버 호환 유지 (드롭 확정). 1.2.2 가 필요한 사용자는 이전 태그를
  사용한다.
- 1.2.2 키 envelope 읽기 호환 (드롭 확정). 구 번들 보유 사용자는
  pyenvector 1.4.x 로 재생성하도록 안내한다.
- 새 인덱스 모드 (HNSW, IVF 가변 등) 노출.
- 신규 RPC 표면 확장. pyenvector 1.4.x 가 가진 RPC 중 Rune 이 쓰지
  않는 것은 SDK 에 포함하지 않는다.
- 다중 키 동시 resident, multi-tenant 추가 기능.

## 3. 1.4.x 변경점 인벤토리 (출처별)

### 3.1 libevi (evi-crypto)

- pinned 커밋 ref: **TBD** (사용자가 작업 시점 결정).
- 새 enum 값 (검증 후 확정):
  - `evi_eval_mode_t::MMS32` — 정수값 TBD (현재 RMP=0, MM=4).
  - `evi_parameter_preset_t::IVF_VCT` — 정수값 TBD (현재 IP0=5, IP1=6).
- C ABI 변화 여부 확인 필요: `evi_keypack_create_from_path`,
  `evi_secret_key_create_from_path`, `evi_seal_info_create`,
  `evi_encryptor_create`, `evi_decryptor_create`.
- `internal/crypto/keymanager_shim.{cpp,h}` 헤더 호환 확인.
- `third_party/evi/include/` 헤더 갱신 + 모든 플랫폼
  (`linux_amd64` · `linux_arm64` · `darwin_amd64` · `darwin_arm64` ·
  `windows_amd64`) 의 정적 라이브러리 (`libevi_c_api.a`, `libevi_crypto.a`,
  `libdeb.a`, `libalea.a`) 재배치.
- `third_party/evi/PROVENANCE` 갱신 (pinned commit, SHA256 표).

### 3.2 proto (ES2 / ES2E)

- 출처: pyenvector 1.4.x 패키지에 포함된 `.proto` (pip 설치 후 추출).
- 추출 범위: **TBD** — pyenvector 1.4.x 의 `.proto` 확인 후, 현 SDK 가
  쓰는 RPC 가 그대로 존재하면 1:1 매핑, 이름·필드 변경이 있으면 반영.
  현 SDK 가 의존하는 11개 RPC 의 기본 골격은 유지될 것으로 예상:
  - `get_index_list`, `create_index`, `delete_index`
  - `get_metadata`, `inner_product`, `batch_insert_data`
  - `get_key_list`, `register_key`, `load_key`, `unload_key`,
    `delete_key`
- 1.4.x 에서 `IndexType` enum 에 `IVF_VCT` 값이 존재해야 함 (확인 필요).
  - 없으면 클라이언트는 동일한 enum 정수를 서버와 합의해 사용.
- proto 파일은 SDK 내 `proto/es2` · `proto/es2e` 같은 경로에
  **그대로 덮어쓰는** 형태로 갈아끼움 (디렉터리 분리 없음).
- 생성물 (`internal/transport/pb/...`) 도 같은 경로 유지. `go_package`
  옵션 유지.

### 3.3 키 envelope

- 출처: pyenvector 1.4.x 가 `pyenvector_keygen` 또는 동등 도구로
  생성하는 `EncKey.json` · `EvalKey.json` · `SecKey.json` 의 실제
  포맷 (pip 설치 후 1회 생성·관찰).
- 변경 가능성이 있는 필드 (확인 필요):
  - envelope JSON 의 키 이름·버전 필드.
  - 내부 payload 가 base64 그대로인지, 새로운 컨테이너 (예: KeyEnvelope
    `version=2`) 인지.
  - `KeyInfo.preset` / `KeyInfo.eval_mode` 문자열 표현 (소문자 `mms32`,
    `ivf_vct` 등).
- `internal/crypto/keymanager_shim.{cpp,h}` 가 envelope JSON 을
  파싱하므로 동기화 필수. nlohmann/json 헤더 호환 확인.

### 3.4 서버 동작 / 기본값

- `RegisterKey` 시 서버에 보내는 `KeyInfo.preset` · `KeyInfo.eval_mode`
  값은 새 화이트리스트 (`ivf_vct`, `mms32`) 로 송신.
- `CreateIndex` 시 `IndexInfo.index_type = IVF_VCT`, `search_type =
  IPOnly` 로 송신 (현재 `FLAT` 자리에 `IVF_VCT`).

### 3.5 IVF_VCT centroid 라이프사이클 (1.4.x 신규)

pyenvector 1.4.x 의 IVF_VCT 동작 (`api/grpc.py` · `index/index.py`) 에서
Go SDK 가 반드시 따라가야 하는 부분만 추림.

- **시점별 클라이언트 centroid 필요 여부**

  | 시점 | centroid 클라이언트에 필요? |
  | --- | --- |
  | `create_index` | ✅ 업로드용 (없으면 SDK 가 임의 생성) |
  | 평문 insert | ✅ `_knn` 평문 매칭으로 `centroid_idx` 산출 |
  | 사전 암호화 (CipherBlock) insert | ❌ 호출자가 `centroid_idx` 직접 채움 |
  | search | ❌ 서버 내부 처리 |

  → IVF_FLAT 과 달리 search 에서 centroid 불필요. SDK 사용자가 search
  중심 워크로드면 클라이언트 메모리 부담 작음.

- **centroid 데이터 모양**: `(nlist, dim) float32`. Rune 환경 (1M / 1024dim)
  표준 출발점 `nlist = 4096` → 16 MiB. pyenvector default 의 `IVF_VCT`
  `nlist = 32768` (64 MiB) 은 학습된 centroid 권장 사양이라 그대로 가져갈
  필요 없음.

- **gRPC 4 MiB 한계**: centroid 페이로드가 한계 초과 → create_index 와
  centroid 다운로드 경로는 스트리밍 필수. 현 SDK 의 `create_index` 가
  이미 `stream` 인 점은 이 흐름에 부합 (proto v2 에서도 stream 유지 확인).

- **서버로 전송되는 insert 단위 데이터**: 벡터당 `centroid_idx: int` 1개
  + `PackedCiphertexts.data: bytes`. one-hot 이나 vector 가 아닌 단일 정수.

- **`_knn` 평문 매칭의 본질**: `data @ centroids.T` → top-k argmax (inner
  product). distance 가 L2 가 아니라 IP 라는 점이 중요 — 입력 벡터는 L2
  정규화 가정. Go 측 구현은 Gonum 순수 Go 로 충분 (단일 쿼리 ~0.3-1ms,
  배치 1024 ~30-80ms 수준; cgo 회피 가능). 병목은 GEMM 이 아니라 centroid
  다운로드/직렬화 쪽.

- **default seed=42 random centroid 의 한계**: 데이터 분포 미반영. 정확도가
  중요한 사용처면 K-means 등으로 학습된 centroid 를 명시적으로 넘겨야 함.
  Go SDK 가 K-means 학습을 제공할지는 §10 TBD (최소지원 원칙상 비채택
  유력).

## 4. 공개 API 변경안

### 4.1 제거

- `Preset` 타입 (`PresetIP0`, `PresetIP1`, `String()`) → 완전 제거.
- `EvalMode` 타입 (`EvalModeRMP`, `EvalModeMM`, `String()`) → 완전 제거.
- `WithKeyPreset(Preset) KeysOption` → 제거.
- `WithKeyEvalMode(EvalMode) KeysOption` → 제거.

### 4.2 유지 (변화 없음)

- `KeysOption`: `WithKeyPath` · `WithKeyID` · `WithKeyDim` ·
  `WithKeyParts`.
- `KeyPart` enum: `KeyPartEnc` · `KeyPartEval` · `KeyPartSec`.
- `Keys` 메서드 표면: `ID() · Dim() · Close() · Encrypt() · Decrypt()`.
- `ClientOption` 전체.
- `Client` 메서드 표면 (ActivateKeys, RegisterKeys, Index, …).
- `Index` 메서드 표면 (`Insert`, `Score`, `GetMetadata`).
- 에러 변수 (`ErrKeysNotFound`, `ErrKeysAlreadyExist`,
  `ErrKeysNotForEncrypt`, `ErrKeysNotForDecrypt`,
  `ErrKeysNotForRegister`).

### 4.3 내부 고정 (사용자 비노출)

- preset 문자열 = `"ivf_vct"` (libevi enum 매핑은 §3.1 참고).
- eval_mode 문자열 = `"mms32"`.
- index_type = `IVF_VCT` (현재 `FLAT` 자리).
- search_type = `IPOnly`.

### 4.4 문서·예제 영향

- `doc.go` 의 Quick start 코드에서 `WithKeyPreset` / `WithKeyEvalMode`
  호출 라인 제거 + 설명 문단 정리.
- `README.md` Quick start 동일 갱신.
- `WithKeyParts` 표는 그대로 (변화 없음).

### 4.5 IVF_VCT centroid 관련 API (의사결정 필요 — §10 TBD)

현 SDK 의 `Index.Insert([][]float32)` 는 평문 → encrypt → 전송만 한다.
1.4.x IVF_VCT 에서는 평문 insert 경로에 centroid_idx 매칭이 끼어든다.
표면을 어디까지 자동화할지 두 축으로 결정해야 함.

- **Insert 자동화 정책 후보**
  - A. 자동: 현 시그니처 유지, SDK 내부에서 centroid 다운로드/캐싱 +
    `_knn` 매칭. 호출자 코드 무변경 (pyenvector parity).
  - B. 명시: `InsertRequest` 에 `CentroidIdx []int` 필수, 호출자가 채움.
    SDK 는 인코딩·전송만 (최소지원 원칙 부합).
  - C. 혼합: 자동 default, `CentroidIdx` 제공 시 그대로 사용 (override).

- **`create_index` centroid 처리 정책 후보**
  - A. `WithIndexCentroids([][]float32)` 노출, 미지정 시 seed=42 random
    fallback (pyenvector 동일).
  - B. centroid 명시 필수, fallback 없음 (사용자가 K-means 등으로 직접
    준비).
  - C. SDK 가 K-means 학습 제공 (비채택 유력).

- **nlist 기본값 정책 후보**
  - A. SDK default 없음, `WithIndexNList(int)` 필수.
  - B. Rune 환경 가정한 default (`4096`).
  - C. pyenvector default (`32768`).

## 5. 내부 구현 영향 (파일 단위)

| 파일 | 변경 |
| ---- | ---- |
| `keysoptions.go` | `Preset`/`EvalMode` 타입·상수·With* 함수 제거. `keysOptions` 구조체에서 `Preset`/`EvalMode` 필드 제거. `validate()` 변화 없음. |
| `keys.go` | `Keys` 구조체의 `preset` / `evalMode` 필드 제거. `GenerateKeys` / `OpenKeysFromFile` 의 `CKKSParams.Preset` / `EvalMode` 는 내부 상수에서 채움. envelope wrap/unwrap 함수 호출은 유지. |
| `internal/crypto/presetmap.go` | `eviPreset*` / `eviEvalMode*` 상수 교체 (`MMS32`, `IVF_VCT` 값으로). `presetToEnum` / `evalModeToEnum` 화이트리스트를 `ivf_vct` / `mms32` 만 허용하도록 좁힘. eval_mode → preset 자동매핑 함수 신설 (`presetForEvalMode`) — 현재는 단일 페어이므로 단순. |
| `internal/crypto/crypto.go` | 인터페이스 변화 없음. |
| `internal/crypto/cryptocgo.go` | libevi 새 enum 정수값 반영 (사용 지점). C 함수 시그니처 변화가 있으면 동기화. |
| `internal/crypto/keymanager_shim.{cpp,h}` | 새 envelope JSON 스키마에 맞춰 파싱·생성 로직 갱신. |
| `internal/crypto/cryptocgo_test.go` | 새 enum / 새 envelope fixture 로 갱신. |
| `proto/es2/*.proto` | pyenvector 1.4.x .proto 의 SDK 필요 부분으로 교체. `IndexType` 에 `IVF_VCT` 포함 확인. |
| `proto/es2e/*.proto` | 동상. |
| `internal/transport/pb/...` | `make proto` 로 재생성. 디렉터리·`go_package` 유지. |
| `client.go` | `Version = "0.1.0"` → `"0.2.0"`. 1.4.x 서버에서 사용하는 새 enum 상수 import 경로 확인. `ActivateKeys` 시 `KeyInfo` 채우는 부분에서 preset/eval_mode 문자열 갱신. |
| `index.go` | `IndexInfo.index_type` 를 `FLAT` → `IVF_VCT` 로 변경. `search_type = IPOnly` 유지. **IVF_VCT centroid 흐름** 추가: `create_index` 시 centroid 스트리밍 업로드, centroid 다운로드/캐싱, `_knn` 매칭. 범위는 §4.5 결정 따름. |
| `indexoptions.go` | §4.5 결정에 따라 `WithIndexCentroids` / `WithIndexNList` 등 추가 가능. 자동 정책이면 표면 변화 없음. |
| `insert.go` · `score.go` · `metadata.go` | proto 메시지 필드 이름 변경이 있으면 그에 맞춰 호출부 조정. §4.5 A/B/C 정책에 따라 `InsertRequest` 시그니처와 `Insert` 내부에서 centroid_idx 채우는 로직 추가. score/metadata 는 로직 변화 없음. |
| `internal/knn/*` (신규 가능) | §4.5 자동/혼합 채택 시 평문 `_knn` (Gonum 또는 직접 IP loop). Gonum 도입 여부는 §10 TBD. |
| `go.mod` | Gonum 도입 시 `gonum.org/v1/gonum` 추가. cgo 없음. |
| `header.go` · `requestid.go` | 변화 없음 (proto v2 에서도 RequestHeader 동일 형태라 가정, .proto 확인 시 검증). |
| `errors.go` | 변화 없음. |
| `tests/e2e/helpers_test.go` | `newTestKeys` 의 옵션 목록에서 `WithKeyPreset` / `WithKeyEvalMode` 제거. 키 생성 후 fixture 는 동적 생성이라 별도 변경 없음. |
| `tests/e2e/*_test.go` | 컴파일 깨지는 부분만 정리 (대부분 helpers 변경으로 흡수). |
| `Makefile` | 변화 없음 (proto 재생성 타깃 유지). |
| `README.md` · `doc.go` | §4.4 항목 반영. |

## 6. 호환성 정책

- **SDK ↔ 서버**: SDK 0.2.0 은 enVector 1.4.x 서버 전용. 1.2.2 서버
  연결은 지원하지 않음 (handshake 자체는 통과할 수 있으나 동작 비보장).
- **SDK ↔ pyenvector 키**: 1.4.x envelope read/write. 구 envelope 미지원.
- **SDK 이전 버전 사용자**: 1.2.2 가 필요하면 `git checkout` tag/commit
  (1.2.2 호환 최종 커밋: `fcf8172` 또는 그 시점의 tag). 별도 백포트
  유지보수는 하지 않음.

## 7. 테스트 & 검증

- e2e 클러스터: 기존 dedicated 인스턴스를 1.4.x 로 업그레이드. 업그레이드
  완료 시점에 SDK 작업과 합류해 e2e 수행.
- 단위 테스트:
  - `keys_test.go` · `keysoptions_test.go` 등에서 제거된 옵션 참조 정리.
  - `internal/crypto/cryptocgo_test.go` 에 새 enum / 새 envelope fixture.
- e2e 시나리오는 `tests/README.md` 매트릭스 그대로 유지 (connectivity ·
  keys lifecycle · index lifecycle · capture · retrieve).
- 회귀 체크리스트:
  1. `make build` / `make vet` / `make test` 통과.
  2. e2e 전 시나리오 통과 (1.4.x 클러스터).
  3. `KeysExist` → `GenerateKeys` → `OpenKeysFromFile` → `ActivateKeys`
     → `Insert` → `Score` → `Decrypt` 라운드트립.
  4. 1.4.x envelope 가 pyenvector 1.4.x 로 생성한 키와 binary 호환
     (cross-tool round-trip 1회 수행).
  5. `KeyPart` 부분 적재 시 권한 에러 (`ErrKeysNotForEncrypt` 등) 정상.

## 8. 릴리스 계획

- 단일 PR. 브랜치: `feat/envector-1.4.x-support` (현재 브랜치 그대로).
- 버전 bump: `Version = "0.1.0"` → `"0.2.0"`.
- CHANGELOG 항목 작성 (요약):
  - **Breaking**: 1.2.2 서버·envelope 지원 종료.
  - **Breaking**: `Preset`/`EvalMode` 타입 및 관련 `With*` 옵션 제거
    (mms32 + IVF_VCT 로 내부 고정).
  - **Internal**: libevi 재pin, proto v2 마이그레이션, 인덱스 타입 기본
    상수를 `IVF_VCT` 로 전환.
- PR 머지 후 태그: `v0.2.0`.

## 9. PR 작업 분해 (체크리스트)

작업은 단일 PR 이지만, 머릿속에서는 다음 순서로 진행하면 컴파일 깨짐
구간을 최소화할 수 있다.

1. **소스 확보**
   - [ ] pyenvector 1.4.x pip 설치, `.proto` · 키 envelope 샘플 · preset
         매핑 코드 추출.
   - [ ] evi-crypto 1.4.x 커밋 ref 결정 (§11 에 기록).
2. **libevi 재pin**
   - [ ] 모든 플랫폼 정적 라이브러리·헤더 교체.
   - [ ] `third_party/evi/PROVENANCE` 갱신 (commit ref, SHA256 표).
   - [ ] `make build` 가 macOS arm64 에서 링크되는지 확인.
3. **proto v2 교체**
   - [ ] `proto/es2/*.proto` · `proto/es2e/*.proto` 갈아끼움.
   - [ ] `make proto` 로 `internal/transport/pb` 재생성.
   - [ ] `make proto-lint` 통과.
4. **internal/crypto 갱신**
   - [ ] `presetmap.go` 의 enum 정수값·화이트리스트 교체, eval_mode →
         preset 자동매핑 함수 추가.
   - [ ] `cryptocgo.go` libevi 새 enum 반영.
   - [ ] `keymanager_shim.{cpp,h}` envelope JSON 스키마 동기화.
5. **공개 API 정리**
   - [ ] `keysoptions.go` 에서 `Preset`/`EvalMode` 타입·상수·With* 함수
         제거. `keysOptions` 필드 정리.
   - [ ] `keys.go` 의 `Keys` 구조체·`Generate`/`Open` 경로 갱신
         (내부 상수에서 preset/eval_mode 주입).
6. **인덱스 모드 상수 교체**
   - [ ] `index.go` 의 `IndexInfo.index_type` 를 `FLAT` → `IVF_VCT`.
   - [ ] 관련 테스트 (`index_test.go`) 의 assertion 갱신.
6a. **IVF_VCT centroid 흐름** (§4.5 결정 후)
   - [ ] `create_index` centroid 업로드 (stream 분할) 구현.
   - [ ] centroid 다운로드/캐싱 (자동 정책 채택 시) 또는 `CentroidIdx`
         필드 (명시 정책 채택 시).
   - [ ] 평문 `_knn` 매칭 구현 (자동/혼합 채택 시; Gonum 여부 §10).
   - [ ] e2e `tests/e2e/index_test.go` · `capture_test.go` 갱신.
7. **버전 bump · 문서**
   - [ ] `client.go` 의 `Version` 상수 `0.2.0`.
   - [ ] `doc.go` · `README.md` Quick start 의 제거된 옵션 라인 삭제.
   - [ ] CHANGELOG 항목 작성 (또는 PR 본문에 포함).
8. **테스트**
   - [ ] 단위 테스트 컴파일 깨짐 해소.
   - [ ] `internal/crypto/cryptocgo_test.go` 의 fixture 1.4.x 화.
   - [ ] e2e 클러스터 업그레이드 완료 후 `make test-e2e` 통과.
9. **회귀 체크리스트** (§7 의 체크리스트 수행).
10. **PR 작성 & 머지 후 `v0.2.0` 태그**.

## 10. 작업 시점 결정 사항 (TBD 목록)

다음 항목은 작업을 시작하면서 본 문서에 채워 넣는다.

- [ ] pyenvector 1.4.x 의 정확한 pip 패키지 버전.
- [ ] evi-crypto 1.4.x 대응 커밋 ref (또는 태그).
- [ ] libevi 새 `MMS32` / `IVF_VCT` enum 의 정수값 (헤더 확인 후).
- [ ] pyenvector 1.4.x 의 `.proto` 에 `IndexType.IVF_VCT` 존재 여부 +
      정수값.
- [ ] 1.4.x 키 envelope JSON 의 변경된 필드 목록.
- [ ] proto v2 에서 추출할 최종 RPC 목록 (현 11개 대비 차분).
  - 특히 centroid 다운로드 RPC (pyenvector 의 `get_index_info` 스트림
    상당) 가 SDK 면에 들어와야 하는지 §4.5 결정에 따라 확정.
- [ ] **IVF_VCT centroid 정책 3종** (§4.5):
  - Insert 자동화 (A 자동 / B 명시 / C 혼합)
  - create_index centroid fallback (A random fallback / B 명시 필수 /
    C SDK 학습)
  - nlist 기본값 (A 없음·필수 / B 4096 / C 32768)
- [ ] Gonum 도입 여부 (Insert 자동/혼합 채택 시 평문 _knn 구현용).
- [ ] e2e 클러스터 1.4.x 업그레이드 완료 일자.

## 11. 참고 / 링크

작업 도중 채울 ref 모음 (확인되면 본문에 채운다).

- pyenvector 1.4.x: TBD (pip 패키지명·버전)
- evi-crypto 1.4.x ref: TBD
- enVector 서버 1.4.x: TBD
- 1.2.2 호환 최종 커밋: `fcf8172` (현 브랜치 분기점)
