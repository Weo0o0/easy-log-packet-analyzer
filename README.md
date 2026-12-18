# easy-log-packet-analyzer
비전공자도 이해하기 쉬운 로그·패킷 분석 도구

## 서비스 소개
로그(`auth.log`/`sshd`, `access.log`, `.evtx`)와 패킷(`.pcap`/`.pcapng`)을 한곳에서 모아, 보안 입문자도 이해하기 쉬운 한국어로 보여 줍니다. 설치 없이 웹에서 바로 써 볼 수 있습니다.

- 지원 형식: `auth.log(sshd)`, `access.log`, `.evtx`, `.pcap`, `.pcapng`
- 파일 최대 크기: 10MB

## 3단계 사용법
1. 첫 화면의 '예시 시나리오 1클릭 체험'을 누르거나 사이드바에서 파일을 업로드합니다.
2. 경고 카드와 타임라인을 확인합니다.
3. 결과를 CSV로 내보냅니다.

## 로컬 실행법
```bash
python3.11 -m venv .venv
.venv/bin/pip install -r requirements.txt
.venv/bin/python -m streamlit run app.py --server.address 127.0.0.1
```

로컬에서 실행할 때는 내 컴퓨터에서만 열리도록 `--server.address 127.0.0.1` 을 붙여요. 공개 웹 배포에서는 이 옵션이 필요 없어요.

테스트:
```bash
.venv/bin/python -m pytest -q
```

## 민감정보 안내
- 회사 실무 로그나 개인정보가 담긴 파일은 올리지 마세요.
- 업로드한 파일은 분석 직후 임시 삭제됩니다.
- 공개 웹에서는 민감한 파일을 올리지 마세요.

