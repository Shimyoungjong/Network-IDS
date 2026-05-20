# 실시간 네트워크 패킷 분석기 + IDS

실시간으로 네트워크 패킷을 캡처하고 머신러닝 기반으로 침입을 탐지하는 시스템입니다.  
React 프론트엔드 + FastAPI 백엔드 구조로 구성되어 있습니다.

## 발표자료

[실시간 네트워크 패킷 분석기 + IDS 프로젝트 발표 (PPT)](https://drive.google.com/file/d/12-RKc6JuCwWpxoR83KvDNsOeUEmaKIpE/view?usp=share_link)

## 주요 기능

- 실시간 패킷 캡처 (Scapy 기반)
- 포트 스캔 / SYN Flood / DDoS / 브루트포스 탐지
- WebSocket을 통한 실시간 데이터 전송
- React 기반 대시보드 UI

## 실행 방법

### 백엔드

```bash
cd backend
sudo ./venv/bin/python3 main.py
```

### 프론트엔드

```bash
npm install
npm start
```

브라우저에서 `http://localhost:3000` 접속

## 개발 환경

- macOS
- Python 3.13
- Node.js 24
- UTM + Kali Linux (공격 트래픽 생성)
- 네트워크 인터페이스: vmenet0

## 기술 스택

- **Frontend**: React, Tailwind CSS
- **Backend**: FastAPI, WebSocket, Scapy
- **탐지**: 규칙 기반 IDS (포트 스캔, SYN Flood, 대용량 패킷, 의심 플래그)
