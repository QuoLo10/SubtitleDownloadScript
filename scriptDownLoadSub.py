import requests
from bs4 import BeautifulSoup
import re
import hashlib
import time
import json
import os
import sys
import argparse
from urllib.parse import urlparse, parse_qs

# Reconfigure standard output to UTF-8 for Windows console support
if sys.stdout.encoding and sys.stdout.encoding.lower() != 'utf-8':
    try:
        sys.stdout.reconfigure(encoding='utf-8')
    except AttributeError:
        pass
if sys.stderr.encoding and sys.stderr.encoding.lower() != 'utf-8':
    try:
        sys.stderr.reconfigure(encoding='utf-8')
    except AttributeError:
        pass

def solve_pow(random_data, difficulty):
    """
    Giải quyết thử thách Proof-of-Work (Anubis WAF) bằng thuật toán SHA-256.
    """
    nonce = 0
    prefix = '0' * difficulty
    start_time = time.time()
    random_bytes = random_data.encode('ascii')
    while True:
        data = random_bytes + str(nonce).encode('ascii')
        h = hashlib.sha256(data).hexdigest()
        if h.startswith(prefix):
            elapsed = int((time.time() - start_time) * 1000)
            return h, nonce, elapsed
        nonce += 1

class OpenSubtitlesDownloader:
    def __init__(self):
        self.headers = {
            'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36',
            'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,image/webp,*/*;q=0.8',
            'Referer': 'https://www.opensubtitles.org/'
        }
        self.session = requests.Session()
        self.session.headers.update(self.headers)

    def fetch_url(self, url):
        """
        Gửi HTTP request và tự động vượt qua WAF Anubis nếu có thử thách PoW.
        Hoạt động chung với MỌI link trên OpenSubtitles.org.
        """
        res = self.session.get(url, allow_redirects=False, timeout=15)
        if res.status_code in (301, 302, 303, 307, 308):
            loc = res.headers.get('location')
            if loc:
                if not loc.startswith('http'):
                    loc = 'https://www.opensubtitles.org' + loc
                
                if '/.within.website/' in loc or 'anubis' in loc:
                    print("🔒 Phát hiện lớp bảo vệ Anubis. Đang bóc tách thử thách...")
                    ch_res = self.session.get(loc, timeout=15)
                    soup = BeautifulSoup(ch_res.text, 'html.parser')
                    ch_script = soup.find('script', id='anubis_challenge')
                    
                    if ch_script and ch_script.string:
                        ch_data = json.loads(ch_script.string)
                        challenge = ch_data['challenge']
                        rules = ch_data['rules']
                        
                        difficulty = rules['difficulty']
                        print(f"⏳ Đang giải Proof-of-Work (Độ khó: {difficulty})...")
                        h, nonce, elapsed = solve_pow(challenge['randomData'], difficulty)
                        print(f"🔑 Giải mã thành công! Nonce: {nonce} ({elapsed}ms)")
                        
                        qs = parse_qs(urlparse(loc).query)
                        target_redir = qs.get('redir', [url])[0]
                        
                        submit_url = 'https://www.opensubtitles.org/.within.website/x/cmd/anubis/api/pass-challenge'
                        params = {
                            'id': challenge['id'],
                            'response': h,
                            'nonce': nonce,
                            'redir': target_redir,
                            'elapsedTime': elapsed
                        }
                        self.session.get(submit_url, params=params, allow_redirects=False, timeout=15)
                        
                        target_url = target_redir if target_redir.startswith('http') else 'https://www.opensubtitles.org' + target_redir
                        res = self.session.get(target_url, timeout=15)
                else:
                    res = self.session.get(loc, timeout=15)
        return res

    def extract_candidates_from_page(self, response_text, source_url=None):
        """
        Trích xuất danh sách các bản phụ đề từ trang HTML:
        1. Xử lý trường hợp trang chi tiết 1 phụ đề duy nhất (Single Subtitle Detail Page, ví dụ /en/subtitles/12865151/...)
        2. Xử lý trang danh sách / bảng kết quả tìm kiếm (#search_results)
        3. Thu thập thẻ tr desc (mô tả), attribute (title, alt, aria-label, href, data-*), và text hiển thị.
        """
        soup = BeautifulSoup(response_text, 'html.parser')
        candidates = []
        seen_ids = set()

        # 1. Kiểm tra xem trang có đại diện cho 1 phụ đề đơn lẻ hay không
        main_sub_ids = set()
        if source_url:
            match = re.search(r'/subtitles/(\d+)', source_url)
            if match:
                main_sub_ids.add(match.group(1))

        # Tìm duy nhất nút download chính của trang chi tiết đơn lẻ (bt-dwl-bt hoặc bt-dwl)
        if not main_sub_ids:
            for a in soup.find_all('a', href=True):
                if a.get('id') == 'bt-dwl-bt' or 'bt-dwl' in a.get('class', []):
                    match = re.search(r'/(\d+)', a['href'])
                    if match:
                        main_sub_ids.add(match.group(1))
                        break

        # Nếu phát hiện phụ đề chính trên trang chi tiết đơn lẻ
        for main_id in main_sub_ids:
            if main_id not in seen_ids:
                seen_ids.add(main_id)
                parts = []
                if soup.title:
                    parts.append(soup.title.get_text(strip=True))
                
                for tag in soup.find_all(['h1', 'h2', 'h3', 'div', 'span', 'a', 'p', 'form']):
                    if tag.find(['table', 'form', 'footer']) and tag.name in ('div', 'form'):
                        continue
                    txt = tag.get_text(strip=True)
                    if txt and len(txt) < 300:
                        parts.append(txt)
                    for attr in ('href', 'title', 'alt', 'aria-label', 'data-title', 'data-content'):
                        val = tag.get(attr)
                        if val:
                            parts.append(str(val))
                            
                candidates.append({
                    'sub_id': main_id,
                    'text': " ".join(parts),
                    'download_link': f"https://dl.opensubtitles.org/en/download/sub/{main_id}"
                })

        # 2. Trích xuất từ bảng kết quả tìm kiếm (#search_results)
        table = soup.find('table', id='search_results')
        if table:
            for tr in table.find_all('tr'):
                tr_id = tr.get('id', '')
                if tr_id and tr_id.startswith('name'):
                    sub_id = tr_id.replace('name', '')
                    if sub_id in seen_ids:
                        continue
                    seen_ids.add(sub_id)
                    
                    row_parts = [tr.get_text(strip=True, separator=' ')]
                    
                    # Thu thập thuộc tính (href, title, alt, data-*) từ tr và các thẻ con
                    for tag in tr.find_all(True):
                        for attr in ('href', 'title', 'alt', 'aria-label', 'data-title', 'data-content', 'data-rel'):
                            val = tag.get(attr)
                            if val:
                                row_parts.append(str(val))
                                
                    # Trích xuất dòng mô tả/comment đi kèm (tr id="descXXXX")
                    desc_tr = table.find('tr', id=f"desc{sub_id}")
                    if desc_tr:
                        row_parts.append(desc_tr.get_text(strip=True, separator=' '))
                        for tag in desc_tr.find_all(True):
                            for attr in ('href', 'title', 'alt', 'aria-label', 'data-title', 'data-content'):
                                val = tag.get(attr)
                                if val:
                                    row_parts.append(str(val))
                    
                    candidates.append({
                        'sub_id': sub_id,
                        'text': " ".join(row_parts),
                        'download_link': f"https://dl.opensubtitles.org/en/download/sub/{sub_id}"
                    })

        # 3. Fallback nếu không có #search_results và chưa có candidate nào
        if not candidates:
            all_links = soup.find_all('a', href=True)
            for a in all_links:
                match = re.search(r'/(?:subtitles|download/sub)/(\d+)', a['href'])
                if match:
                    sub_id = match.group(1)
                    if sub_id in seen_ids:
                        continue
                    seen_ids.add(sub_id)
                    
                    text_parts = [a.get_text(strip=True), a['href']]
                    if a.get('title'):
                        text_parts.append(a['title'])
                    parent = a.find_parent('tr') or a.find_parent('div')
                    if parent:
                        text_parts.append(parent.get_text(strip=True, separator=' '))
                        for tag in parent.find_all(True):
                            for attr in ('href', 'title', 'alt', 'aria-label', 'data-title'):
                                if tag.get(attr):
                                    text_parts.append(str(tag[attr]))
                    
                    candidates.append({
                        'sub_id': sub_id,
                        'text': " ".join(text_parts),
                        'download_link': f"https://dl.opensubtitles.org/en/download/sub/{sub_id}"
                    })

        return candidates

    def search_subtitles_by_url(self, url):
        """
        Quét phụ đề từ một đường dẫn bất kỳ trên OpenSubtitles.org (Movie ID, IMDb ID, Search URL...)
        """
        print(f"🔍 Đang truy cập URL: {url}...")
        res = self.fetch_url(url)
        return self.extract_candidates_from_page(res.text, source_url=url)

    def search_subtitles_for_episode(self, show_name, season_num, ep_num, lang="vie"):
        """
        Quét phụ đề cho 1 tập phim truyền hình (TV Show).
        """
        ep_code = f"S{season_num:02d}E{ep_num:02d}"
        query = f"{show_name} {ep_code}".replace(" ", "+")
        url = f"https://www.opensubtitles.org/en/search/sublanguageid-{lang}/moviename-{query}"
        
        print(f"🔍 Quét phụ đề cho {ep_code}...")
        res = self.fetch_url(url)
        return self.extract_candidates_from_page(res.text, source_url=url)

    def score_subtitle(self, text):
        """
        Chấm điểm chất lượng phụ đề:
        - Ưu tiên âm thanh AAC 2.0 (điểm số cao)
        - Ưu tiên chất lượng video 1080p, WEB-DL/AMZN/NF
        - Trừ điểm đối với bản 480p, 720p (chỉ khi không có 1080p)
        """
        t = text.lower()
        # Chuẩn hóa dấu câu thành khoảng trắng để regex/match chính xác hơn
        t_norm = re.sub(r'[\.\-_\+]', ' ', t)
        score = 0
        
        # 1. Kiểm tra độ phân giải (chỉ nhận match chính xác từ 1080p, tránh nhầm với lượt tải "1080")
        is_1080p = bool(re.search(r'\b1080p?\b', t))
        is_720p = bool(re.search(r'\b720p?\b', t))
        is_480p = bool(re.search(r'\b480p?\b', t))
        
        if is_1080p:
            score += 100
        elif any(k in t for k in ['nf', 'amzn', 'web-dl', 'webdl', 'web']):
            score += 70
        elif 'bluray' in t and not (is_480p or is_720p):
            score += 60

        if not is_1080p:
            if is_480p:
                score -= 100
            elif is_720p:
                score -= 50

        # 2. Kiểm tra chất lượng âm thanh (Ưu tiên AAC 2.0 hơn AC3 5.1)
        is_aac_20 = bool(re.search(r'\baac[ ._\-]*2[ ._]0\b', t_norm)) or 'aac 2 0' in t_norm or 'aac2 0' in t_norm or 'aac20' in t
        is_aac_other = 'aac' in t_norm or bool(re.search(r'\baac\b', t_norm))
        
        has_51_channel = bool(re.search(r'\b(5[ ._]1|6[ ._]?ch|6[ ._]?channel|7[ ._]1)\b', t))
        has_ac3_term = bool(re.search(r'\b(ac3|ac 3|dd|ddp|dd\+|eac3|e ac3|e ac 3|dolby|dolby digital)\b', t)) or ('ac3' in t_norm) or ('dd' in t_norm)
        
        is_ac3_51 = (
            bool(re.search(r'\b(ac3|dd|ddp|eac3|e ac3|dolby)[ ._\+\-]*5[ ._]1\b', t_norm)) or
            bool(re.search(r'\b5[ ._]1[ ._\+\-]*(ac3|dd|ddp|eac3|dolby)\b', t_norm)) or
            ('dd5 1' in t_norm or 'dd51' in t or 'ddp5 1' in t_norm or 'ddp51' in t or 'ac3 5 1' in t_norm or 'ac351' in t or 'eac3 5 1' in t_norm) or
            (has_ac3_term and has_51_channel) or
            bool(re.search(r'\bac3[ ._\-]*6[ ._]?ch\b', t_norm))
        )
        
        is_ac3_other = (
            'ac3' in t_norm or 'ddp' in t_norm or 'eac3' in t_norm or 'dolby' in t_norm or
            bool(re.search(r'\b(ac3|dd|ddp|eac3)\b', t_norm))
        )
        
        if is_aac_20:
            score += 150  # Ưu tiên cao nhất cho AAC 2.0
        elif is_aac_other:
            score += 100  # Ưu tiên AAC nói chung
        elif is_ac3_51:
            score += 15
        elif is_ac3_other:
            score += 10
        elif has_51_channel or 'dts' in t_norm:
            score += 5
            
        return score

    def select_best_subtitle(self, candidates):
        """
        Chọn phụ đề có điểm chất lượng cao nhất.
        """
        if not candidates:
            return None
            
        scored = []
        for c in candidates:
            score = self.score_subtitle(c['text'])
            scored.append((score, c))
            
        scored.sort(key=lambda x: x[0], reverse=True)
        return scored[0][1]

    def download_subtitle(self, sub_info, output_dir):
        """
        Tải file phụ đề ZIP về thư mục chỉ định.
        """
        sub_id = sub_info['sub_id']
        url = sub_info['download_link']
        
        # Kiểm tra xem file ZIP chứa sub_id này đã tồn tại trong output_dir chưa
        if os.path.exists(output_dir):
            for existing_file in os.listdir(output_dir):
                if existing_file.lower().endswith('.zip') and sub_id in existing_file:
                    print(f"⏩ File ZIP cho sub ID {sub_id} đã tồn tại: {existing_file}. Bỏ qua.")
                    return os.path.join(output_dir, existing_file)

        res = self.session.get(url, timeout=20)
        res.raise_for_status()
        
        # Lấy tên file từ header Content-Disposition
        filename = None
        cd = res.headers.get('content-disposition')
        if cd:
            match = re.search(r'filename="([^"]+)"', cd)
            if match:
                filename = match.group(1)
        
        if not filename:
            filename = f"subtitle_{sub_id}.zip"
            
        os.makedirs(output_dir, exist_ok=True)
        file_path = os.path.join(output_dir, filename)
        
        with open(file_path, 'wb') as f:
            f.write(res.content)
            
        print(f"📥 Đã tải thành công: {filename}")
        return file_path

class SubsceneDownloader:
    def __init__(self):
        self.headers = {
            'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36',
            'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,image/webp,*/*;q=0.8',
        }
        self.session = requests.Session()
        self.session.headers.update(self.headers)
        self.cached_candidates = []
        self.cached_url = ""

    def fetch_url(self, url):
        return self.session.get(url, timeout=15)

    def extract_candidates_from_page(self, response_text):
        soup = BeautifulSoup(response_text, 'html.parser')
        candidates = []
        tbody = soup.find('tbody')
        if not tbody:
            return candidates
            
        for tr in tbody.find_all('tr'):
            a_tag = tr.find('a', href=re.compile(r'/subtitle/\d+'))
            if not a_tag:
                continue
                
            match = re.search(r'/subtitle/(\d+)', a_tag['href'])
            if not match:
                continue
            sub_id = match.group(1)
            
            lang_span = tr.find('span', class_=re.compile(r'l r'))
            lang = lang_span.get_text(strip=True) if lang_span else ''
            
            text = a_tag.get_text(separator=' ', strip=True)
            
            candidates.append({
                'sub_id': sub_id,
                'text': text,
                'lang': lang,
                'download_link': f"https://sub-scene.com/download/{sub_id}"
            })
        return candidates

    def get_candidates_for_episode(self, url, season_num, ep_num, lang="vie"):
        if self.cached_url != url:
            print(f"🔍 Đang tải trang Subscene: {url}...")
            res = self.fetch_url(url)
            self.cached_candidates = self.extract_candidates_from_page(res.text)
            self.cached_url = url
            
        lang_lower = lang.lower()
        if lang_lower in ('vie', 'vietnamese', 'vn'):
            target_langs = ['vietnamese']
        elif lang_lower in ('eng', 'english', 'en'):
            target_langs = ['english']
        elif lang_lower in ('ara', 'arabic', 'ar'):
            target_langs = ['arabic']
        else:
            target_langs = [lang_lower]
            
        filtered = []
        ep_code1 = f"s{season_num:02d}e{ep_num:02d}"
        ep_code2 = f"s{season_num}e{ep_num}"
        
        for c in self.cached_candidates:
            c_lang = c.get('lang', '').lower()
            if target_langs and not any(l in c_lang for l in target_langs):
                continue
                
            text_lower = c['text'].lower()
            if ep_code1 in text_lower or ep_code2 in text_lower:
                filtered.append(c)
                
        return filtered

    def search_subtitles_by_url(self, url):
        print(f"🔍 Đang truy cập URL Subscene: {url}...")
        res = self.fetch_url(url)
        return self.extract_candidates_from_page(res.text)

    def download_subtitle(self, sub_info, output_dir):
        sub_id = sub_info['sub_id']
        url = sub_info['download_link']
        
        if os.path.exists(output_dir):
            for existing_file in os.listdir(output_dir):
                if existing_file.lower().endswith('.zip') and sub_id in existing_file:
                    print(f"⏩ File ZIP cho sub ID {sub_id} đã tồn tại: {existing_file}. Bỏ qua.")
                    return os.path.join(output_dir, existing_file)

        res = self.session.get(url, timeout=20)
        res.raise_for_status()
        
        filename = None
        cd = res.headers.get('content-disposition')
        if cd:
            match = re.search(r'filename="([^"]+)"', cd)
            if match:
                filename = match.group(1)
        
        if not filename:
            filename = f"subscene_{sub_id}.zip"
            
        os.makedirs(output_dir, exist_ok=True)
        file_path = os.path.join(output_dir, filename)
        
        with open(file_path, 'wb') as f:
            f.write(res.content)
            
        print(f"📥 Đã tải thành công (Subscene): {filename}")
        return file_path

def parse_seasons(seasons_input):
    """
    Hàm phân tích chuỗi season, hỗ trợ dạng:
    - '2' -> [2]
    - '1-5' -> [1, 2, 3, 4, 5]
    - '1,3,5' -> [1, 3, 5]
    - '1-3,5' -> [1, 2, 3, 5]
    """
    if not seasons_input:
        return []
    seasons = []
    for part in str(seasons_input).split(','):
        part = part.strip()
        if '-' in part:
            try:
                start, end = map(int, part.split('-'))
                seasons.extend(range(start, end + 1))
            except ValueError:
                pass
        else:
            try:
                seasons.append(int(part))
            except ValueError:
                pass
    return sorted(list(set(seasons)))

def main():
    parser = argparse.ArgumentParser(description="Tool tự động tải phụ đề chất lượng cao (1080p, AAC 2.0) từ OpenSubtitles.org")
    parser.add_argument("--url", type=str, default=None, help="Đường dẫn URL tìm kiếm hoặc IMDb ID trên OpenSubtitles.org")
    parser.add_argument("--show", type=str, default="The mentalist", help="Tên phim bộ (ví dụ: 'The Mentalist', 'Breaking Bad')")
    parser.add_argument("--season", type=int, default=6, help="Số Season đơn lẻ (ví dụ: 1)")
    parser.add_argument("--seasons", type=str, default=None, help="Khoảng hoặc danh sách Season (ví dụ: '1-5', '1,2,3', '2')")
    parser.add_argument("--episodes", type=int, default=23, help="Số tập tối đa quét trong mỗi Season (mặc định: 30)")
    parser.add_argument("--max-missing", type=int, default=3, help="Số tập liên tiếp không có sub để tự dừng season (mặc định: 3)")
    parser.add_argument("--output", type=str, default=r"F:\Movies\Mentalist3\Season6\s5suv", help="Thư mục lưu phụ đề tải về")
    parser.add_argument("--lang", type=str, default="vie", help="Mã ngôn ngữ phụ đề (mặc định: vie)")

    parser.add_argument("--subscene-url", type=str, default="https://sub-scene.com", help="URL trang phim trên sub-scene.com dùng làm fallback")

    args = parser.parse_args()
    downloader = OpenSubtitlesDownloader()
    subscene_downloader = SubsceneDownloader()

    # Thư mục lưu phụ đề
    output_dir = args.output

    # Trường hợp 1: Người dùng truyền trực tiếp một URL bất kỳ từ OpenSubtitles hoặc Subscene
    if args.url:
        print(f"==================================================")
        print(f"🌐 Bắt đầu tải phụ đề từ URL: {args.url}")
        print(f"📁 Thư mục lưu: {output_dir}")
        print(f"==================================================")
        
        if "sub-scene.com" in args.url:
            candidates = subscene_downloader.search_subtitles_by_url(args.url)
            active_downloader = subscene_downloader
            best_sub = downloader.select_best_subtitle(candidates)
        else:
            candidates = downloader.search_subtitles_by_url(args.url)
            active_downloader = downloader
            best_sub = downloader.select_best_subtitle(candidates)
            
        if not candidates:
            print("❌ Không tìm thấy link tải phụ đề từ URL này.")
            return
        
        print(f"🔍 Tìm thấy {len(candidates)} bản phụ đề.")
        if best_sub:
            print(f"⭐ Bản phụ đề tốt nhất (ID: {best_sub['sub_id']}): {best_sub['text'][:80]}...")
            active_downloader.download_subtitle(best_sub, output_dir)
        return

    # Trường hợp 2: Tải trọn bộ Season cho Phim Bộ (TV Show)
    show_name = args.show if args.show else "The Mentalist"

    # Xử lý danh sách các season cần tải
    if args.seasons:
        target_seasons = parse_seasons(args.seasons)
    elif args.season is not None:
        target_seasons = [args.season]
    else:
        target_seasons = [1]  # Mặc định season 1 nếu không chỉ định

    total_downloaded_all = 0
    max_missing_allowed = args.max_missing
    max_episodes = args.episodes

    for season in target_seasons:
        # Nếu tải nhiều season, lưu vào từng thư mục Season_XX con để tổ chức ngăn nắp
        if len(target_seasons) > 1:
            season_output_dir = os.path.join(output_dir, f"Season_{season:02d}")
        else:
            season_output_dir = output_dir

        print(f"\n==================================================")
        print(f"🎬 Bắt đầu quét & tải phụ đề {show_name.title()} Season {season}")
        print(f"📁 Thư mục lưu: {season_output_dir}")
        print(f"🎯 Ưu tiên chất lượng: Video 1080p, Audio AAC 2.0")
        print(f"==================================================")

        downloaded_count = 0
        consecutive_missing = 0

        for ep in range(1, max_episodes + 1):
            ep_code = f"S{season:02d}E{ep:02d}"
            candidates = downloader.search_subtitles_for_episode(show_name, season, ep, lang=args.lang)
            
            # Fallback to Subscene if OpenSubtitles fails
            active_downloader = downloader
            if not candidates and args.subscene_url:
                print(f"⚠️ OpenSubtitles không có, chuyển sang tìm kiếm trên Subscene ({args.subscene_url})...")
                candidates = subscene_downloader.get_candidates_for_episode(args.subscene_url, season, ep, lang=args.lang)
                active_downloader = subscene_downloader
            
            if not candidates:
                print(f"❌ Không tìm thấy phụ đề cho {ep_code}")
                consecutive_missing += 1
                if consecutive_missing >= max_missing_allowed:
                    print(f"⚠️ Phát hiện {consecutive_missing} tập liên tiếp không có phụ đề. Tự động dừng Season {season}.")
                    break
                continue
                
            consecutive_missing = 0  # Reset counter khi tìm thấy tập mới
            best_sub = downloader.select_best_subtitle(candidates)
            print(f"⭐ Bản tối ưu nhất cho {ep_code} (ID: {best_sub['sub_id']}): {best_sub['text'][:80]}...")
            
            saved_path = active_downloader.download_subtitle(best_sub, season_output_dir)
            if saved_path:
                downloaded_count += 1
                
            time.sleep(1) # Nghỉ 1s giữa các request để giữ an toàn cho session

        total_downloaded_all += downloaded_count
        print(f"✅ Hoàn thành Season {season}! Đã tải/kiểm tra phụ đề cho {downloaded_count} tập phim.")

    print(f"\n🎉 TẤT CẢ HOÀN THÀNH! Tổng cộng đã tải phụ đề cho {total_downloaded_all} tập phim trên {len(target_seasons)} Season.")

if __name__ == "__main__":
    main()