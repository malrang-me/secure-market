# -*- coding: utf-8 -*-
import re, sys
import requests

B = "http://127.0.0.1:5050"

def csrf(s, path):
    r = s.get(B + path)
    m = re.search(r'name="csrf_token" value="([0-9a-f]+)"', r.text)
    return m.group(1) if m else None

def main():
    ok = 0; fail = 0
    def check(name, cond):
        nonlocal ok, fail
        print(("[OK] " if cond else "[FAIL] ") + name)
        ok += cond; fail += (not cond)

    # --- 사용자 A 가입/로그인 ---
    sa = requests.Session()
    t = csrf(sa, "/register")
    sa.post(B+"/register", data={"csrf_token": t, "username": "alice", "password": "password123"})
    t = csrf(sa, "/login")
    r = sa.post(B+"/login", data={"csrf_token": t, "username": "alice", "password": "password123"}, allow_redirects=True)
    check("A 로그인", "지갑" in r.text)

    # --- CSRF 없이 POST → 400 차단 ---
    r = sa.post(B+"/items/new", data={"title": "x", "description": "y", "price": "1"})
    check("CSRF 토큰 없는 POST 차단(400)", r.status_code == 400)

    # --- 상품 등록 ---
    t = csrf(sa, "/items/new")
    r = sa.post(B+"/items/new", data={"csrf_token": t, "title": "아이폰 팝니다", "description": "깨끗해요", "price": "5000"}, allow_redirects=True)
    check("상품 등록", "아이폰 팝니다" in r.text)

    # --- XSS 시도: 스크립트가 이스케이프되는지 ---
    t = csrf(sa, "/items/new")
    sa.post(B+"/items/new", data={"csrf_token": t, "title": "<script>alert(1)</script>", "description": "d", "price": "0"}, allow_redirects=True)
    r = sa.get(B+"/")
    check("XSS 이스케이프(원본 <script> 미노출)", "<script>alert(1)</script>" not in r.text and "&lt;script&gt;" in r.text)

    # --- 검색(파라미터 바인딩) ---
    r = sa.get(B+"/search", params={"q": "아이폰"})
    check("검색 동작", "아이폰 팝니다" in r.text)
    r = sa.get(B+"/search", params={"q": "' OR '1'='1"})
    check("SQLi 문자열이 결과를 부풀리지 않음", "아이폰 팝니다" not in r.text)

    # --- 사용자 B 가입 ---
    sb = requests.Session()
    t = csrf(sb, "/register")
    sb.post(B+"/register", data={"csrf_token": t, "username": "bob", "password": "password123"})

    # --- 송금 A→B ---
    t = csrf(sa, "/wallet")
    r = sa.post(B+"/wallet", data={"csrf_token": t, "to": "bob", "amount": "30000"}, allow_redirects=True)
    check("정상 송금", "송금했습니다" in r.text)
    # 잔액 부족 송금
    t = csrf(sa, "/wallet")
    r = sa.post(B+"/wallet", data={"csrf_token": t, "to": "bob", "amount": "999999999"}, allow_redirects=True)
    check("잔액부족 거부", "잔액이 부족" in r.text)
    # 자기 송금
    t = csrf(sa, "/wallet")
    r = sa.post(B+"/wallet", data={"csrf_token": t, "to": "alice", "amount": "1"}, allow_redirects=True)
    check("자기송금 거부", "자기 자신" in r.text)

    # --- 비로그인 접근 차단 ---
    sx = requests.Session()
    r = sx.get(B+"/wallet", allow_redirects=False)
    check("비로그인 지갑 접근 → 리다이렉트", r.status_code in (301,302))
    r = sx.get(B+"/admin", allow_redirects=False)
    check("비로그인 관리자 접근 차단", r.status_code == 403)

    # --- 일반 사용자의 관리자 접근 차단 ---
    r = sa.get(B+"/admin", allow_redirects=False)
    check("일반사용자 관리자 접근 403", r.status_code == 403)

    # --- 관리자 로그인 + 상품 차단 ---
    sadm = requests.Session()
    t = csrf(sadm, "/login")
    r = sadm.post(B+"/login", data={"csrf_token": t, "username": "admin", "password": "admin123!"}, allow_redirects=True)
    check("관리자 로그인", "관리자 대시보드" in r.text)

    print(f"\n결과: {ok} passed, {fail} failed")
    sys.exit(1 if fail else 0)

if __name__ == "__main__":
    main()
