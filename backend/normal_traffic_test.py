import requests
import threading
import random
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

TARGET_URL = "http://172.20.10.5:5000/board"

NORMAL_TITLES = [
    "안녕하세요", "오늘 날씨 좋네요", "공지사항입니다", "질문있어요",
    "감사합니다", "오늘 점심 뭐먹지", "주말 잘 보내세요", "좋은 하루 되세요",
    "반갑습니다", "잘 부탁드립니다", "정보 공유합니다", "도움 요청드려요",
    "후기 남깁니다", "자유게시판", "오늘의 일기",
]

NORMAL_CONTENTS = [
    "반갑습니다 잘 부탁드려요", "오늘도 좋은 하루 되세요", "확인 부탁드립니다",
    "감사합니다 도움이 됐어요", "잘 읽었습니다", "좋은 정보 감사해요",
    "다음에 또 올게요", "열심히 하겠습니다", "잘 부탁드립니다",
    "좋은 하루 보내세요", "유익한 내용이었어요", "공감합니다",
    "저도 같은 생각이에요", "도움이 많이 됐습니다", "감사히 잘 봤어요",
]

# ==================== 설정 ====================
TARGET_COUNT = 100000   # 목표 수집량
THREAD_COUNT = 30       # 스레드 수 (올림)
# ==============================================

counter_lock = threading.Lock()
counter = 0

def make_session():
    """커넥션 재사용으로 속도 향상"""
    session = requests.Session()
    adapter = HTTPAdapter(
        pool_connections=10,
        pool_maxsize=20,
        max_retries=Retry(total=0)  # 재시도 없음 (속도 우선)
    )
    session.mount('http://', adapter)
    return session

def normal_traffic(repeat):
    global counter
    session = make_session()

    for _ in range(repeat):
        try:
            req_type = random.randint(0, 2)

            if req_type == 0:
                # GET 요청
                session.get(TARGET_URL, timeout=3)
            elif req_type == 1:
                # POST 요청 (정상 글쓰기)
                data = {
                    'title': random.choice(NORMAL_TITLES),
                    'content': random.choice(NORMAL_CONTENTS)
                }
                session.post(TARGET_URL, data=data, timeout=3)
            else:
                # 검색 요청
                session.get(
                    TARGET_URL + "?search=" + random.choice(NORMAL_TITLES),
                    timeout=3
                )

            with counter_lock:
                counter += 1
                if counter % 5000 == 0:
                    print(f"[*] 진행중: {counter:,} / {TARGET_COUNT:,}")

        except Exception:
            pass

def main():
    print(f"[*] 정상 트래픽 시작 → {TARGET_URL}")
    print(f"[*] 스레드: {THREAD_COUNT}, 목표: {TARGET_COUNT:,}개")

    repeat_per_thread = TARGET_COUNT // THREAD_COUNT

    threads = []
    for i in range(THREAD_COUNT):
        t = threading.Thread(target=normal_traffic, args=(repeat_per_thread,))
        threads.append(t)
        t.start()

    for t in threads:
        t.join()

    print(f"[*] 완료! 총 {counter:,}개 요청")

if __name__ == '__main__':
    main()
