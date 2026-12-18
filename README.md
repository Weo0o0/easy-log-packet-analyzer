# easy-log-packet-analyzer
비전공자도 이해하기 쉬운 로그·패킷 분석 도구

## 서비스 소개
로그(`auth.log`/`sshd`, `access.log`, `.evtx`)와 패킷(`.pcap`, `.pcapng`)을 한곳에 모아, 보안 입문자도 이해하기 쉬운 한국어로 보여 줍니다. FastAPI 백엔드와 React(Vite) 웹 화면으로 구성되어 있습니다.

- 지원 형식: `auth.log(sshd)`, `access.log`, `.evtx`, `.pcap`, `.pcapng`
- 파일 최대 크기: 10MB

## 3단계 사용법
1. 예시 시나리오를 한 번에 불러오거나, 내 컴퓨터의 로그·패킷 파일을 업로드합니다.
2. 경고 카드, 근거 단계, 타임라인, 기록 분해(Inspector)로 무슨 일이 있었는지 확인합니다.
3. 필터링된 표를 CSV로 내보내거나 오늘의 분석 노트(Markdown)로 저장합니다.

## 로컬 실행 방법 (처음 환경 기준)

### 사전 준비
- Python 3.11 이상
- Node.js 18 이상 (`npm` 포함)

### 1. 백엔드 실행 (FastAPI)
프로젝트 루트 폴더에서 터미널을 열고 아래 명령을 순서대로 실행합니다.

```bash
python3.11 -m venv .venv
.venv/bin/pip install -r requirements.txt
.venv/bin/uvicorn backend.main:app --host 127.0.0.1 --port 8000 --reload
```

> Windows PowerShell에서는 `.venv/bin/...` 대신 `.venv\Scripts\pip`, `.venv\Scripts\uvicorn`을 사용합니다.

실행 후 `http://127.0.0.1:8000/api/health`에 접속해 `{"status":"ok"}`가 보이면 정상입니다.

### 2. 프론트엔드 실행 (React + Vite)
새 터미널을 하나 더 열고 `frontend/` 폴더에서 실행합니다.

```bash
cd frontend
npm install
npm run dev
```

브라우저에서 `http://localhost:5173`을 열면 바로 사용할 수 있습니다.
로컬 개발 중에는 Vite가 `/api` 요청을 자동으로 `http://127.0.0.1:8000` 백엔드로 전달하므로 별도 환경 변수를 설정하지 않아도 됩니다.

필요한 환경 변수 목록과 예시는 루트의 `.env.example`을 참고하세요.

## 테스트 및 빌드 명령

백엔드(Python) 테스트:
```bash
.venv/bin/python -m pytest -q
```

프론트엔드(React/TypeScript) 테스트·타입 체크·빌드:
```bash
cd frontend
npm test
npm run typecheck
npm run build
```

## 무료 배포 설정 안내 (Render + Vercel)
저장소 루트에 배포 설정 파일(`render.yaml`, `vercel.json`, `.env.example`)이 준비되어 있습니다.

### 1. 백엔드: Render (Python Web Service)
- 루트의 `render.yaml`을 그대로 사용합니다.
- 시작 명령: `uvicorn backend.main:app --host 0.0.0.0 --port $PORT`
- Render 환경 변수 설정:
  - `ELPA_ALLOWED_ORIGINS`: 배포된 Vercel 프론트엔드 주소를 정확히 입력합니다. (예: `https://your-app.vercel.app`)
  - 여러 도메인을 허용할 때는 쉼표(`,`)로 구분합니다.
  - **보안상 와일드카드(`*`) CORS는 허용하지 않으며, `*`가 포함된 값은 백엔드에서 자동으로 무시됩니다.**

### 2. 프론트엔드: Vercel (Vite)
- 루트의 `vercel.json`이 `frontend/`를 빌드해 `frontend/dist`를 배포합니다.
- Vercel 환경 변수 설정:
  - `VITE_API_BASE_URL`: 배포된 Render 백엔드 주소를 입력합니다. (예: `https://your-elpa-api.onrender.com`, 끝에 `/` 없이)
- Render의 `ELPA_ALLOWED_ORIGINS`와 Vercel 도메인이 정확히 일치해야 브라우저에서 API 호출이 허용됩니다.

## 민감정보 안내
- 회사 실무 로그나 개인정보가 담긴 파일은 올리지 마세요.
- 업로드한 파일은 분석 직후 삭제됩니다.
- 공개 웹 배포 환경에서는 학습용·예시 데이터만 사용해 주세요.

## 레거시 Streamlit 앱 (`app.py`)
기존 Streamlit 앱(`app.py`)은 수정하지 않고 그대로 유지되어 있습니다. 필요할 때만 아래 명령으로 별도 실행할 수 있습니다.

```bash
.venv/bin/python -m streamlit run app.py --server.address 127.0.0.1
```
