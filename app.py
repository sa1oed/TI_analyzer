from flask import Flask, render_template, request, jsonify, send_from_directory
from dotenv import load_dotenv
import re
import requests
from typing import Dict, Any
import os
import json

load_dotenv()

app = Flask(__name__)

API_KEYS = {
    'virustotal': os.getenv('VT_API_KEY', ''),
    'abuseipdb': os.getenv('ABUSEIPDB_API_KEY', ''),
    'kaspersky_opentip': os.getenv('KASPERSKY_OPENTIP_API_KEY', ''),
}


def detect_type(input_str: str) -> str:
    """Определяет тип входных данных"""
    input_str = input_str.strip()
    if re.match(r'^[a-fA-F0-9]{64}$', input_str):
        return 'sha256'
    if re.match(r'^[a-fA-F0-9]{40}$', input_str):
        return 'sha1'
    if re.match(r'^[a-fA-F0-9]{32}$', input_str):
        return 'md5'
    if re.match(r'^(\d{1,3}\.){3}\d{1,3}$', input_str):
        return 'ip'
    if re.match(r'^[a-z]{32}$', input_str):
        return 'extension'
    if re.match(r'^[a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?)*$', input_str):
        return 'domain'
    return 'unknown'


def query_virustotal(indicator: str, indicator_type: str) -> Dict[str, Any]:
    """Запрос к VirusTotal API"""
    if not API_KEYS['virustotal']:
        return {'error': 'VT API key не настроен. Добавь VT_API_KEY в .env'}

    headers = {'x-apikey': API_KEYS['virustotal']}

    try:
        if indicator_type in ['sha256', 'sha1', 'md5']:
            url = f'https://www.virustotal.com/api/v3/files/{indicator}'
        elif indicator_type == 'domain':
            url = f'https://www.virustotal.com/api/v3/domains/{indicator}'
        elif indicator_type == 'ip':
            url = f'https://www.virustotal.com/api/v3/ip_addresses/{indicator}'
        else:
            return {'error': 'Неподдерживаемый тип для VT'}

        response = requests.get(url, headers=headers, timeout=15)

        if response.status_code == 200:
            data = response.json().get('data', {})
            attrs = data.get('attributes', {})
            stats = attrs.get('last_analysis_stats', {})

            result = {
                'source': 'VirusTotal',
                'malicious': stats.get('malicious', 0),
                'suspicious': stats.get('suspicious', 0),
                'undetected': stats.get('undetected', 0),
                'harmless': stats.get('harmless', 0),
                'url': f'https://www.virustotal.com/gui/search/{indicator}'
            }

            if indicator_type in ['sha256', 'sha1', 'md5']:
                sig_info = attrs.get('signature_info', {}) or {}
                raw_verified = sig_info.get('verified', '') if sig_info else ''

                if not sig_info or not raw_verified:
                    verified_status = 'unsigned'
                elif 'unsign' in raw_verified.lower() or 'not signed' in raw_verified.lower():
                    verified_status = 'unsigned'
                elif 'invalid' in raw_verified.lower():
                    verified_status = 'invalid'
                elif 'expir' in raw_verified.lower():
                    verified_status = 'expired'
                elif 'valid' in raw_verified.lower() or 'signed' in raw_verified.lower():
                    verified_status = 'signed'
                else:
                    verified_status = 'unsigned'

                has_real_signature = bool(
                    sig_info.get('signers') or
                    sig_info.get('product') or
                    sig_info.get('original name')
                )

                if has_real_signature and verified_status != 'unsigned':
                    result['signature'] = {
                        'verified': verified_status,
                        'signers': sig_info.get('signers', 'N/A'),
                        'product': sig_info.get('product', 'N/A'),
                        'description': sig_info.get('description', 'N/A'),
                        'file_version': sig_info.get('file version', 'N/A'),
                        'original_name': sig_info.get('original name', 'N/A'),
                        'copyright': sig_info.get('copyright', 'N/A'),
                    }
                else:
                    result['signature'] = {
                        'verified': 'unsigned',
                        'signers': 'N/A', 'product': 'N/A',
                        'description': 'N/A', 'file_version': 'N/A',
                        'original_name': 'N/A', 'copyright': 'N/A',
                    }

                result['file_info'] = {
                    'meaningful_name': attrs.get('meaningful_name', 'N/A'),
                    'type_description': attrs.get('type_description', 'N/A'),
                    'type_tag': attrs.get('type_tag', 'N/A'),
                    'size': attrs.get('size', 0),
                    'magic': attrs.get('magic', 'N/A'),
                    'md5': attrs.get('md5', 'N/A'),
                    'sha1': attrs.get('sha1', 'N/A'),
                    'names': attrs.get('names', [])[:5],
                    'reputation': attrs.get('reputation', 0),
                    'times_submitted': attrs.get('times_submitted', 0),
                }

                threat_class = attrs.get('popular_threat_classification', {})
                if threat_class:
                    result['threat_classification'] = {
                        'suggested_label': threat_class.get('suggested_threat_label', 'N/A'),
                        'categories': [c.get('value', '') for c in threat_class.get('popular_threat_category', [])[:3]],
                        'families': [f.get('value', '') for f in threat_class.get('popular_threat_family', [])[:3]],
                    }

            return result
        elif response.status_code == 404:
            return {'source': 'VirusTotal', 'not_found': True}
        elif response.status_code == 401:
            return {'source': 'VirusTotal', 'error': 'Неверный VT API ключ'}
        elif response.status_code == 429:
            return {'source': 'VirusTotal', 'error': 'Лимит VT (4/мин). Подожди.'}
        else:
            return {'source': 'VirusTotal', 'error': f'HTTP {response.status_code}'}
    except Exception as e:
        return {'source': 'VirusTotal', 'error': str(e)}


def query_abuseipdb(ip: str) -> Dict[str, Any]:
    """Запрос к AbuseIPDB"""
    if not API_KEYS['abuseipdb']:
        return {'source': 'AbuseIPDB', 'error': 'API ключ не настроен. Добавь ABUSEIPDB_API_KEY в .env'}

    headers = {'Key': API_KEYS['abuseipdb'], 'Accept': 'application/json'}

    try:
        url = 'https://api.abuseipdb.com/api/v2/check'
        params = {'ipAddress': ip, 'maxAgeInDays': 90}
        response = requests.get(url, headers=headers, params=params, timeout=10)

        if response.status_code == 200:
            data = response.json()['data']
            return {
                'source': 'AbuseIPDB',
                'abuse_confidence': data.get('abuseConfidenceScore', 0),
                'reports': data.get('totalReports', 0),
                'country': data.get('countryCode', 'Unknown'),
                'isp': data.get('isp', 'N/A'),
                'usageType': data.get('usageType', 'N/A'),
                'url': f'https://www.abuseipdb.com/check/{ip}'
            }
        elif response.status_code == 401:
            return {'source': 'AbuseIPDB', 'error': 'Неверный API ключ AbuseIPDB'}
        elif response.status_code == 429:
            return {'source': 'AbuseIPDB', 'error': 'Превышен лимит запросов'}
        else:
            return {'source': 'AbuseIPDB', 'error': f'HTTP {response.status_code}'}
    except Exception as e:
        return {'source': 'AbuseIPDB', 'error': str(e)}


def query_kaspersky_opentip(indicator: str, indicator_type: str) -> Dict[str, Any]:
    """Запрос к Kaspersky OpenTIP API"""
    if not API_KEYS['kaspersky_opentip']:
        return {'source': 'Kaspersky OpenTIP', 'error': 'API ключ не настроен. Добавь KASPERSKY_OPENTIP_API_KEY в .env'}

    headers = {
        'x-api-key': API_KEYS['kaspersky_opentip'],
        'Accept': 'application/json'
    }

    try:
        # Правильные endpoint'ы с query parameter ?request=
        if indicator_type in ['sha256', 'sha1', 'md5']:
            url = f'https://opentip.kaspersky.com/api/v1/search/hash?request={indicator}'
        elif indicator_type == 'ip':
            url = f'https://opentip.kaspersky.com/api/v1/search/ip?request={indicator}'
        elif indicator_type == 'domain':
            url = f'https://opentip.kaspersky.com/api/v1/search/domain?request={indicator}'
        else:
            return {'source': 'Kaspersky OpenTIP', 'error': 'Неподдерживаемый тип для OpenTIP'}

        response = requests.get(url, headers=headers, timeout=15)

        # Проверяем, что ответ не пустой
        if not response.content:
            return {
                'source': 'Kaspersky OpenTIP',
                'found': False,
                'status': 'CLEAN',
                'message': 'Пустой ответ от API (индикатор не найден)'
            }

        # HTTP статусы ошибок
        if response.status_code == 204:
            return {
                'source': 'Kaspersky OpenTIP',
                'found': False,
                'status': 'CLEAN',
                'message': 'Индикатор не найден в базе Kaspersky OpenTIP'
            }
        elif response.status_code == 401:
            return {'source': 'Kaspersky OpenTIP', 'error': 'Неверный API ключ. Проверь KASPERSKY_OPENTIP_API_KEY в .env'}
        elif response.status_code == 403:
            return {'source': 'Kaspersky OpenTIP', 'error': 'Превышены квота или лимит запросов'}
        elif response.status_code == 404:
            return {
                'source': 'Kaspersky OpenTIP',
                'found': False,
                'status': 'CLEAN',
                'message': 'Результаты анализа не найдены'
            }
        elif response.status_code == 400:
            return {'source': 'Kaspersky OpenTIP', 'error': 'Недопустимый запрос. Проверь формат индикатора'}
        elif response.status_code != 200:
            return {'source': 'Kaspersky OpenTIP', 'error': f'HTTP {response.status_code}: {response.text[:200]}'}

        # Пытаемся распарсить JSON (даже если Content-Type не application/json)
        try:
            data = response.json()
        except (json.JSONDecodeError, ValueError) as e:
            # Если не JSON - показываем содержимое ответа для диагностики
            response_text = response.text[:500] if response.text else 'Пустой ответ'
            return {
                'source': 'Kaspersky OpenTIP',
                'error': f'Ответ не является JSON. Content-Type: {response.headers.get("Content-Type", "unknown")}. Содержимое: {response_text}'
            }

        # Проверяем, что data - это словарь
        if not isinstance(data, dict):
            return {
                'source': 'Kaspersky OpenTIP',
                'error': f'Неожиданный формат ответа: {type(data).__name__}. Содержимое: {str(data)[:500]}'
            }

        # Определяем зону
        zone = data.get('Zone', 'Grey')

        # Определяем, найден ли индикатор
        is_found = zone != 'Grey' or bool(
            data.get('FileGeneralInfo') or
            data.get('IpGeneralInfo') or
            data.get('DomainGeneralInfo')
        )

        if is_found:
            result = {
                'source': 'Kaspersky OpenTIP',
                'found': True,
                'zone': zone,
                'url': f'https://opentip.kaspersky.com/search/{indicator}'
            }

            # === ИНФОРМАЦИЯ О ФАЙЛЕ (для хешей) ===
            file_info = data.get('FileGeneralInfo', {})
            if file_info:
                result['file_status'] = data.get('FileStatus', 'N/A')
                result['file_info'] = {
                    'md5': file_info.get('Md5', 'N/A'),
                    'sha1': file_info.get('Sha1', 'N/A'),
                    'sha256': file_info.get('Sha256', 'N/A'),
                    'size': file_info.get('Size', 0),
                    'type': file_info.get('Type', 'N/A'),
                    'signer': file_info.get('Signer', 'N/A'),
                    'packer': file_info.get('Packer', 'N/A'),
                    'first_seen': file_info.get('FirstSeen', 'N/A'),
                    'last_seen': file_info.get('LastSeen', 'N/A'),
                    'hits_count': file_info.get('HitsCount', 0),
                }

            # === ИНФОРМАЦИЯ ОБ IP ===
            ip_info = data.get('IpGeneralInfo', {})
            if ip_info:
                result['ip_status'] = ip_info.get('Status', 'N/A')
                result['ip_info'] = {
                    'ip': ip_info.get('Ip', indicator),
                    'country_code': ip_info.get('CountryCode', 'N/A'),
                    'hits_count': ip_info.get('HitsCount', 0),
                    'first_seen': ip_info.get('FirstSeen', 'N/A'),
                    'categories': ip_info.get('Categories', []),
                    'categories_with_zone': ip_info.get('CategoriesWithZone', []),
                }

            # === WHOIS ДЛЯ IP ===
            ip_whois = data.get('IpWhoIs', {})
            if ip_whois:
                net_info = ip_whois.get('Net', {})
                result['ip_whois'] = {
                    'range_start': net_info.get('RangeStart', 'N/A'),
                    'range_end': net_info.get('RangeEnd', 'N/A'),
                    'created': net_info.get('Created', 'N/A'),
                    'changed': net_info.get('Changed', 'N/A'),
                    'name': net_info.get('Name', 'N/A'),
                }

            # === ИНФОРМАЦИЯ О ДОМЕНЕ ===
            domain_info = data.get('DomainGeneralInfo', {})
            if domain_info:
                result['domain_status'] = data.get('DomainStatus', 'N/A')
                result['domain_info'] = {
                    'domain': domain_info.get('Domain', indicator),
                    'files_count': domain_info.get('FilesCount', 0),
                    'urls_count': domain_info.get('UrlsCount', 0),
                    'hits_count': domain_info.get('HitsCount', 0),
                    'ipv4_count': domain_info.get('Ipv4Count', 0),
                    'categories': domain_info.get('Categories', []),
                    'categories_with_zone': domain_info.get('CategoriesWithZone', []),
                }

            # === WHOIS ДЛЯ ДОМЕНА ===
            whois_info = data.get('DomainWhoIsInfo', {})
            if whois_info:
                result['whois_info'] = {
                    'domain_name': whois_info.get('DomainName', 'N/A'),
                    'created': whois_info.get('Created', 'N/A'),
                    'updated': whois_info.get('Updated', 'N/A'),
                    'expires': whois_info.get('Expires', 'N/A'),
                    'registrar': whois_info.get('Registrar', {}).get('Info', 'N/A') if isinstance(whois_info.get('Registrar'), dict) else 'N/A',
                    'name_servers': whois_info.get('NameServers', []),
                    'contacts': whois_info.get('Contacts', []),
                    'domain_status': whois_info.get('DomainStatus', []),
                    'registration_org': whois_info.get('RegistrationOrganization', 'N/A'),
                }

            # === ДЕТЕКТЫ (для хешей) ===
            detections_info = data.get('DetectionsInfo', [])
            if detections_info:
                result['detections_info'] = [
                    {
                        'detection_name': d.get('DetectionName', 'N/A'),
                        'zone': d.get('Zone', 'N/A'),
                        'detection_method': d.get('DetectionMethod', 'N/A'),
                        'last_detect_date': d.get('LastDetectDate', 'N/A'),
                        'description_url': d.get('DescriptionUrl', 'N/A')
                    }
                    for d in detections_info[:10]
                ]

            # === ДИНАМИЧЕСКИЙ АНАЛИЗ (для хешей) ===
            dynamic_results = data.get('DynamicAnalysisResults', {})
            if dynamic_results:
                result['dynamic_analysis'] = {
                    'detections': dynamic_results.get('Detections', []),
                    'suspicious_activities': dynamic_results.get('SuspiciousActivities', []),
                    'extracted_files': dynamic_results.get('ExtractedFiles', []),
                    'network_activities': dynamic_results.get('NetworkActivities', []),
                    'dynamic_detections': dynamic_results.get('DynamicDetections', []),
                    'triggered_rules': dynamic_results.get('TriggeredNetworkRules', []),
                }

            return result
        else:
            return {
                'source': 'Kaspersky OpenTIP',
                'found': False,
                'status': 'CLEAN',
                'message': 'Индикатор не найден в базе Kaspersky OpenTIP'
            }

    except requests.exceptions.Timeout:
        return {'source': 'Kaspersky OpenTIP', 'error': 'Превышено время ожидания'}
    except requests.exceptions.ConnectionError:
        return {'source': 'Kaspersky OpenTIP', 'error': 'Ошибка соединения с сервером Kaspersky'}
    except Exception as e:
        return {'source': 'Kaspersky OpenTIP', 'error': f'{type(e).__name__}: {str(e)}'}


def analyze_indicator(indicator: str) -> Dict[str, Any]:
    """Основная функция анализа"""
    indicator_type = detect_type(indicator)

    if indicator_type == 'unknown':
        return {'type': 'unknown', 'error': 'Не удалось определить тип индикатора'}

    results = {
        'indicator': indicator,
        'type': indicator_type,
        'type_display': {
            'sha256': 'SHA-256 хеш',
            'sha1': 'SHA-1 хеш',
            'md5': 'MD5 хеш',
            'domain': 'Домен',
            'ip': 'IP адрес',
            'extension': 'Браузерное расширение'
        }.get(indicator_type, 'Unknown'),
        'sources': []
    }

    results['sources'].append(query_virustotal(indicator, indicator_type))

    if indicator_type == 'ip':
        results['sources'].append(query_abuseipdb(indicator))

    results['sources'].append(query_kaspersky_opentip(indicator, indicator_type))

    return results


@app.route('/')
def index():
    return render_template('index.html')


@app.route('/favicon.ico')
def favicon():
    return send_from_directory(
        os.path.join(app.root_path, 'static', 'images'),
        'favicon.svg',
        mimetype='image/svg+xml'
    )


@app.route('/analyze', methods=['POST'])
def analyze():
    indicator = request.json.get('indicator', '').strip()
    if not indicator:
        return jsonify({'error': 'Пустой индикатор'}), 400
    result = analyze_indicator(indicator)
    return jsonify(result)


if __name__ == '__main__':
    app.run(debug=True, host='0.0.0.0', port=5000)