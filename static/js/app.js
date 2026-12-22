/* ============================================
   TI_ANALYZER // CYBERPUNK THEME
   ============================================ */

async function analyzeIndicator() {
    const indicator = document.getElementById('indicator').value.trim();
    
    if (!indicator) {
        alert('> ОШИБКА: ПУСТОЙ ВВОД. ВВЕДИТЕ ИНДИКАТОР.');
        return;
    }
    
    const loading = document.getElementById('loading');
    const results = document.getElementById('results');
    const btn = document.getElementById('analyzeBtn');
    
    loading.style.display = 'block';
    results.style.display = 'none';
    results.innerHTML = '';
    btn.disabled = true;
    
    try {
        const response = await fetch('/analyze', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ indicator })
        });
        
        const data = await response.json();
        
        if (data.error) {
            results.innerHTML = `<div class="error-box">[ КРИТИЧЕСКАЯ ОШИБКА ] ${data.error}</div>`;
        } else {
            displayResults(data);
        }
    } catch (error) {
        results.innerHTML = `<div class="error-box">[ СБОЙ СОЕДИНЕНИЯ ] ${error.message}</div>`;
    } finally {
        loading.style.display = 'none';
        results.style.display = 'block';
        btn.disabled = false;
    }
}

function displayResults(data) {
    const results = document.getElementById('results');
    
    let html = `
        <div class="result-header">
            <h3>${data.indicator}</h3>
            <span class="type-badge">ТИП ОБЪЕКТА: ${data.type_display.toUpperCase()}</span>
        </div>
        <div class="deco-line"></div>
    `;
    
    data.sources.forEach(source => {
        if (source.error) {
            html += `
                <div class="source-card" style="border-left-color: var(--cp-red);">
                    <h4 style="color: var(--cp-red);">⚠ ${source.source || 'UNKNOWN_SOURCE'}</h4>
                    <div class="error-box">[ СБОЙ ЗАПРОСА ] ${source.error}</div>
                </div>
            `;
        } else if (source.not_found) {
            html += `
                <div class="source-card">
                    <h4>// ${source.source.toUpperCase()}</h4>
                    <div class="stat">
                        <span class="stat-label">STATUS</span>
                        <span class="stat-value warning">NOT FOUND IN DATABASE</span>
                    </div>
                </div>
            `;
        } else {
            html += `<div class="source-card"><h4>// ${source.source.toUpperCase()}</h4>`;
            
            if (source.source === 'VirusTotal') {
                const malClass = source.malicious > 0 ? 'danger' : 'safe';
                const susClass = source.suspicious > 0 ? 'warning' : 'safe';
                
                html += `
                    <div class="stat-grid">
                        <div class="stat"><span class="stat-label">MALICIOUS</span><span class="stat-value ${malClass}">${source.malicious}</span></div>
                        <div class="stat"><span class="stat-label">SUSPICIOUS</span><span class="stat-value ${susClass}">${source.suspicious}</span></div>
                        <div class="stat"><span class="stat-label">UNDETECTED</span><span class="stat-value safe">${source.undetected || 0}</span></div>
                        <div class="stat"><span class="stat-label">HARMLESS</span><span class="stat-value safe">${source.harmless || 0}</span></div>
                    </div>
                `;
                
                if (source.signature || source.file_info) {
                    html += `<div class="file-info-section">`;
                    
                    if (source.signature) {
                        const sig = source.signature;
                        const sigStatus = (sig.verified || '').toLowerCase();
                        let sigClass, sigIcon, sigText;
                        
                        if (sigStatus === 'unsigned' || sigStatus === 'not signed' || sigStatus === 'unknown' || !sigStatus) {
                            sigClass = 'danger'; sigIcon = '⚠️'; sigText = 'НЕ ПОДПИСАН';
                        } else if (sigStatus === 'invalid') {
                            sigClass = 'danger'; sigIcon = '❌'; sigText = 'ПОДПИСЬ НЕВАЛИДНА';
                        } else if (sigStatus === 'expired') {
                            sigClass = 'warning'; sigIcon = '⏰'; sigText = 'ПОДПИСЬ ИСТЕКЛА';
                        } else if (sigStatus === 'signed' || sigStatus === 'valid') {
                            sigClass = 'safe'; sigIcon = '✅'; sigText = 'ПОДПИСАН';
                        } else {
                            sigClass = 'danger'; sigIcon = '⚠️'; sigText = `СТАТУС: ${sig.verified || 'НЕИЗВЕСТНО'}`;
                        }
                        
                        const hasRealData = sig.product !== 'N/A' || sig.signers !== 'N/A' || sig.original_name !== 'N/A';
                        
                        if (hasRealData && sigStatus !== 'unsigned') {
                            html += `
                                <div class="info-block signature-block">
                                    <h5 class="info-block-title">🔐 ЦИФРОВАЯ ПОДПИСЬ</h5>
                                    <div class="stat-grid">
                                        <div class="stat"><span class="stat-label">СТАТУС</span><span class="stat-value ${sigClass}">${sigIcon} ${sigText}</span></div>
                                        ${sig.product !== 'N/A' ? `<div class="stat"><span class="stat-label">ВЕНДОР / ПРОДУКТ</span><span class="stat-value info-value">${sig.product}</span></div>` : ''}
                                        ${sig.description !== 'N/A' ? `<div class="stat"><span class="stat-label">ОПИСАНИЕ</span><span class="stat-value info-value">${sig.description}</span></div>` : ''}
                                        ${sig.file_version !== 'N/A' ? `<div class="stat"><span class="stat-label">ВЕРСИЯ</span><span class="stat-value info-value">${sig.file_version}</span></div>` : ''}
                                        ${sig.original_name !== 'N/A' ? `<div class="stat"><span class="stat-label">ОРИГ. ИМЯ</span><span class="stat-value info-value">${sig.original_name}</span></div>` : ''}
                                        ${sig.signers !== 'N/A' ? `<div class="stat full-width"><span class="stat-label">ПОДПИСАНТЫ</span><span class="stat-value info-value">${sig.signers}</span></div>` : ''}
                                        ${sig.copyright !== 'N/A' ? `<div class="stat full-width"><span class="stat-label">COPYRIGHT</span><span class="stat-value info-value">${sig.copyright}</span></div>` : ''}
                                    </div>
                                </div>
                            `;
                        } else {
                            html += `
                                <div class="info-block signature-block">
                                    <h5 class="info-block-title">🔐 ЦИФРОВАЯ ПОДПИСЬ</h5>
                                    <div class="stat-grid">
                                        <div class="stat full-width"><span class="stat-label">СТАТУС</span><span class="stat-value ${sigClass}">${sigIcon} ${sigText}</span></div>
                                    </div>
                                </div>
                            `;
                        }
                    }
                    
                    if (source.file_info) {
                        const fi = source.file_info;
                        const sizeKB = (fi.size / 1024).toFixed(2);
                        const sizeMB = (fi.size / (1024 * 1024)).toFixed(2);
                        const sizeStr = fi.size > 1024*1024 ? `${sizeMB} MB` : `${sizeKB} KB`;
                        
                        html += `
                            <div class="info-block file-block">
                                <h5 class="info-block-title">📦 МЕТАДАННЫЕ ФАЙЛА</h5>
                                <div class="stat-grid">
                                    ${fi.meaningful_name !== 'N/A' ? `<div class="stat"><span class="stat-label">ИМЯ ФАЙЛА</span><span class="stat-value info-value">${fi.meaningful_name}</span></div>` : ''}
                                    ${fi.type_description !== 'N/A' ? `<div class="stat"><span class="stat-label">ТИП ФАЙЛА</span><span class="stat-value info-value">${fi.type_description}</span></div>` : ''}
                                    <div class="stat"><span class="stat-label">РАЗМЕР</span><span class="stat-value info-value">${sizeStr}</span></div>
                                    <div class="stat"><span class="stat-label">ЗАГРУЗОК</span><span class="stat-value info-value">${fi.times_submitted}</span></div>
                                    ${fi.md5 !== 'N/A' ? `<div class="stat"><span class="stat-label">MD5</span><span class="stat-value info-value mono">${fi.md5}</span></div>` : ''}
                                    ${fi.sha1 !== 'N/A' ? `<div class="stat"><span class="stat-label">SHA1</span><span class="stat-value info-value mono">${fi.sha1}</span></div>` : ''}
                                    ${fi.magic !== 'N/A' ? `<div class="stat full-width"><span class="stat-label">MAGIC</span><span class="stat-value info-value mono">${fi.magic}</span></div>` : ''}
                                </div>
                        `;
                        
                        if (fi.names && fi.names.length > 0) {
                            html += `
                                <div class="names-block">
                                    <span class="stat-label">ИЗВЕСТНЫЕ ИМЕНА:</span>
                                    <div class="names-list">
                                        ${fi.names.map(n => `<span class="name-tag">${n}</span>`).join('')}
                                    </div>
                                </div>
                            `;
                        }
                        html += `</div>`;
                    }
                    
                    if (source.threat_classification) {
                        const tc = source.threat_classification;
                        if (tc.suggested_label !== 'N/A' || tc.categories.length > 0) {
                            html += `
                                <div class="info-block threat-block">
                                    <h5 class="info-block-title">🎯 КЛАССИФИКАЦИЯ УГРОЗЫ</h5>
                                    <div class="stat-grid">
                                        ${tc.suggested_label !== 'N/A' ? `<div class="stat full-width"><span class="stat-label">МЕТКА VT</span><span class="stat-value danger">${tc.suggested_label}</span></div>` : ''}
                                        ${tc.categories.length > 0 ? `<div class="stat"><span class="stat-label">КАТЕГОРИИ</span><span class="stat-value warning">${tc.categories.join(', ')}</span></div>` : ''}
                                        ${tc.families.length > 0 ? `<div class="stat"><span class="stat-label">СЕМЕЙСТВА</span><span class="stat-value warning">${tc.families.join(', ')}</span></div>` : ''}
                                    </div>
                                </div>
                            `;
                        }
                    }
                    
                    html += `</div>`;
                }
            } else if (source.source === 'Kaspersky OpenTIP') {
                if (!source.found && source.status === 'CLEAN') {
                    html += `
                        <div class="stat-grid">
                            <div class="stat"><span class="stat-label">СТАТУС</span><span class="stat-value safe">✅ CLEAN</span></div>
                            <div class="stat full-width"><span class="stat-label">ИНДИКАТОР НЕ НАЙДЕН В БАЗЕ</span><span class="stat-value info-value">${source.message}</span></div>
                        </div>
                    `;
                } else {
                    const zone = source.zone || 'Grey';
                    let zoneClass = 'warning', zoneIcon = '⚠️', zoneText = zone;
                    
                    if (zone === 'Red') { zoneClass = 'danger'; zoneIcon = '🔴'; zoneText = 'ВРЕДОНОСНЫЙ'; }
                    else if (zone === 'Orange') { zoneClass = 'danger'; zoneIcon = '🟠'; zoneText = 'НЕДОВЕРЕННЫЙ'; }
                    else if (zone === 'Yellow') { zoneClass = 'warning'; zoneIcon = '🟡'; zoneText = 'РЕКЛАМНОЕ ПО'; }
                    else if (zone === 'Green') { zoneClass = 'safe'; zoneIcon = '🟢'; zoneText = 'БЕЗОПАСНЫЙ'; }
                    else if (zone === 'Grey') { zoneClass = 'warning'; zoneIcon = '⚪'; zoneText = 'НЕ ОПРЕДЕЛЕНО'; }

                    html += `
                        <div class="stat-grid">
                            <div class="stat"><span class="stat-label">ЗОНА</span><span class="stat-value ${zoneClass}">${zoneIcon} ${zoneText}</span></div>
                            ${source.file_status && source.file_status !== 'N/A' ? `<div class="stat"><span class="stat-label">СТАТУС</span><span class="stat-value ${zoneClass}">${source.file_status}</span></div>` : ''}
                            ${source.ip_status && source.ip_status !== 'N/A' ? `<div class="stat"><span class="stat-label">IP СТАТУС</span><span class="stat-value info-value">${source.ip_status}</span></div>` : ''}
                            ${source.domain_status && source.domain_status !== 'N/A' ? `<div class="stat"><span class="stat-label">ДОМЕН СТАТУС</span><span class="stat-value ${zoneClass}">${source.domain_status}</span></div>` : ''}
                        </div>
                    `;

                    // Информация о файле (для хешей)
                    if (source.file_info) {
                        const fi = source.file_info;
                        const sizeKB = (fi.size / 1024).toFixed(2);
                        const sizeMB = (fi.size / (1024 * 1024)).toFixed(2);
                        const sizeStr = fi.size > 1024*1024 ? `${sizeMB} MB` : `${sizeKB} KB`;

                        html += `
                            <div class="info-block file-block">
                                <h5 class="info-block-title">📦 ИНФОРМАЦИЯ О ФАЙЛЕ</h5>
                                <div class="stat-grid">
                                    ${fi.type !== 'N/A' ? `<div class="stat"><span class="stat-label">ТИП</span><span class="stat-value info-value">${fi.type}</span></div>` : ''}
                                    <div class="stat"><span class="stat-label">РАЗМЕР</span><span class="stat-value info-value">${sizeStr}</span></div>
                                    ${fi.signer !== 'N/A' ? `<div class="stat"><span class="stat-label">ПОДПИСАНТ</span><span class="stat-value info-value">${fi.signer}</span></div>` : ''}
                                    ${fi.packer !== 'N/A' ? `<div class="stat"><span class="stat-label">УПАКОВЩИК</span><span class="stat-value info-value">${fi.packer}</span></div>` : ''}
                                    <div class="stat"><span class="stat-label">ОБРАЩЕНИЙ</span><span class="stat-value info-value">${fi.hits_count}</span></div>
                                    ${fi.first_seen !== 'N/A' ? `<div class="stat"><span class="stat-label">ПЕРВАЯ ЗАПИСЬ</span><span class="stat-value info-value mono">${fi.first_seen}</span></div>` : ''}
                                    ${fi.last_seen !== 'N/A' ? `<div class="stat"><span class="stat-label">ПОСЛЕДНЯЯ ЗАПИСЬ</span><span class="stat-value info-value mono">${fi.last_seen}</span></div>` : ''}
                                    ${fi.md5 !== 'N/A' ? `<div class="stat"><span class="stat-label">MD5</span><span class="stat-value info-value mono">${fi.md5}</span></div>` : ''}
                                    ${fi.sha1 !== 'N/A' ? `<div class="stat"><span class="stat-label">SHA1</span><span class="stat-value info-value mono">${fi.sha1}</span></div>` : ''}
                                    ${fi.sha256 !== 'N/A' ? `<div class="stat full-width"><span class="stat-label">SHA256</span><span class="stat-value info-value mono">${fi.sha256}</span></div>` : ''}
                                </div>
                            </div>
                        `;
                    }

                    // Информация об IP
                    if (source.ip_info) {
                        const ipi = source.ip_info;
                        html += `
                            <div class="info-block file-block">
                                <h5 class="info-block-title">🌐 ИНФОРМАЦИЯ ОБ IP</h5>
                                <div class="stat-grid">
                                    <div class="stat"><span class="stat-label">IP</span><span class="stat-value info-value mono">${ipi.ip}</span></div>
                                    <div class="stat"><span class="stat-label">СТРАНА</span><span class="stat-value info-value">${ipi.country_code}</span></div>
                                    <div class="stat"><span class="stat-label">ОБРАЩЕНИЙ</span><span class="stat-value info-value">${ipi.hits_count}</span></div>
                                    ${ipi.first_seen !== 'N/A' ? `<div class="stat"><span class="stat-label">ПЕРВАЯ ЗАПИСЬ</span><span class="stat-value info-value mono">${ipi.first_seen}</span></div>` : ''}
                                </div>
                                ${ipi.categories && ipi.categories.length > 0 ? `
                                    <div class="names-block">
                                        <span class="stat-label">КАТЕГОРИИ:</span>
                                        <div class="names-list">
                                            ${ipi.categories.map(c => `<span class="name-tag">${c}</span>`).join('')}
                                        </div>
                                    </div>
                                ` : ''}
                                ${ipi.categories_with_zone && ipi.categories_with_zone.length > 0 ? `
                                    <div class="names-block">
                                        <span class="stat-label">КАТЕГОРИИ С ЗОНАМИ:</span>
                                        <div class="names-list">
                                            ${ipi.categories_with_zone.map(c => `<span class="name-tag" style="border-color: ${c.Zone === 'Red' ? 'var(--cp-red)' : 'var(--cp-yellow)'};">${c.Name} (${c.Zone})</span>`).join('')}
                                        </div>
                                    </div>
                                ` : ''}
                            </div>
                        `;
                    }

                    // WHOIS для IP
                    if (source.ip_whois) {
                        const ipw = source.ip_whois;
                        html += `
                            <div class="info-block file-block">
                                <h5 class="info-block-title">📋 СЕТЕВАЯ ИНФОРМАЦИЯ (WHOIS)</h5>
                                <div class="stat-grid">
                                    <div class="stat"><span class="stat-label">НАЗВАНИЕ СЕТИ</span><span class="stat-value info-value">${ipw.name}</span></div>
                                    <div class="stat"><span class="stat-label">ДИАПАЗОН НАЧАЛО</span><span class="stat-value info-value mono">${ipw.range_start}</span></div>
                                    <div class="stat"><span class="stat-label">ДИАПАЗОН КОНЕЦ</span><span class="stat-value info-value mono">${ipw.range_end}</span></div>
                                    ${ipw.created !== 'N/A' ? `<div class="stat"><span class="stat-label">СОЗДАНО</span><span class="stat-value info-value mono">${ipw.created}</span></div>` : ''}
                                    ${ipw.changed !== 'N/A' ? `<div class="stat"><span class="stat-label">ИЗМЕНЕНО</span><span class="stat-value info-value mono">${ipw.changed}</span></div>` : ''}
                                </div>
                            </div>
                        `;
                    }

                    // Информация о домене
                    if (source.domain_info) {
                        const di = source.domain_info;
                        html += `
                            <div class="info-block file-block">
                                <h5 class="info-block-title">🌍 ИНФОРМАЦИЯ О ДОМЕНЕ</h5>
                                <div class="stat-grid">
                                    <div class="stat"><span class="stat-label">ВРЕДОНОСНЫХ ФАЙЛОВ</span><span class="stat-value ${di.files_count > 0 ? 'danger' : 'safe'}">${di.files_count}</span></div>
                                    <div class="stat"><span class="stat-label">ВРЕДОНОСНЫХ URL</span><span class="stat-value ${di.urls_count > 0 ? 'danger' : 'safe'}">${di.urls_count}</span></div>
                                    <div class="stat"><span class="stat-label">IP АДРЕСОВ</span><span class="stat-value info-value">${di.hits_count}</span></div>
                                    <div class="stat"><span class="stat-label">IPv4</span><span class="stat-value info-value">${di.ipv4_count}</span></div>
                                </div>
                                ${di.categories && di.categories.length > 0 ? `
                                    <div class="names-block">
                                        <span class="stat-label">КАТЕГОРИИ:</span>
                                        <div class="names-list">
                                            ${di.categories.map(c => `<span class="name-tag">${c}</span>`).join('')}
                                        </div>
                                    </div>
                                ` : ''}
                                ${di.categories_with_zone && di.categories_with_zone.length > 0 ? `
                                    <div class="names-block">
                                        <span class="stat-label">КАТЕГОРИИ С ЗОНАМИ:</span>
                                        <div class="names-list">
                                            ${di.categories_with_zone.map(c => `<span class="name-tag" style="border-color: ${c.Zone === 'Red' ? 'var(--cp-red)' : 'var(--cp-yellow)'};">${c.Name} (${c.Zone})</span>`).join('')}
                                        </div>
                                    </div>
                                ` : ''}
                            </div>
                        `;
                    }

                    // WHOIS для домена
                    if (source.whois_info) {
                        const wi = source.whois_info;
                        html += `
                            <div class="info-block file-block">
                                <h5 class="info-block-title">📋 WHOIS ИНФОРМАЦИЯ</h5>
                                <div class="stat-grid">
                                    ${wi.domain_name !== 'N/A' ? `<div class="stat"><span class="stat-label">ДОМЕН</span><span class="stat-value info-value">${wi.domain_name}</span></div>` : ''}
                                    ${wi.created !== 'N/A' ? `<div class="stat"><span class="stat-label">СОЗДАН</span><span class="stat-value info-value mono">${wi.created}</span></div>` : ''}
                                    ${wi.expires !== 'N/A' ? `<div class="stat"><span class="stat-label">ИСТЕКАЕТ</span><span class="stat-value info-value mono">${wi.expires}</span></div>` : ''}
                                    ${wi.registrar !== 'N/A' ? `<div class="stat"><span class="stat-label">РЕГИСТРАТОР</span><span class="stat-value info-value">${wi.registrar}</span></div>` : ''}
                                    ${wi.registration_org !== 'N/A' ? `<div class="stat full-width"><span class="stat-label">ОРГАНИЗАЦИЯ</span><span class="stat-value info-value">${wi.registration_org}</span></div>` : ''}
                                </div>
                                ${wi.name_servers && wi.name_servers.length > 0 ? `
                                    <div class="names-block">
                                        <span class="stat-label">DNS СЕРВЕРЫ:</span>
                                        <div class="names-list">
                                            ${wi.name_servers.map(ns => `<span class="name-tag">${ns}</span>`).join('')}
                                        </div>
                                    </div>
                                ` : ''}
                            </div>
                        `;
                    }

                    // Детекты (для хешей)
                    if (source.detections_info && source.detections_info.length > 0) {
                        html += `
                            <div class="info-block threat-block">
                                <h5 class="info-block-title">🛡️ ОБНАРУЖЕННЫЕ УГРОЗЫ</h5>
                                <div class="names-block">
                                    ${source.detections_info.map(d => `
                                        <div style="margin-bottom: 8px; padding: 8px; background: rgba(0,0,0,0.3); border-left: 3px solid ${d.zone === 'Red' ? 'var(--cp-red)' : 'var(--cp-yellow)'};">
                                            <div style="margin-bottom: 4px;"><span class="stat-label">УГРОЗА:</span><span class="stat-value ${d.zone === 'Red' ? 'danger' : 'warning'}">${d.detection_name}</span></div>
                                            <div style="margin-bottom: 4px;"><span class="stat-label">МЕТОД:</span><span class="stat-value info-value">${d.detection_method}</span></div>
                                            <div style="margin-bottom: 4px;"><span class="stat-label">ДАТА:</span><span class="stat-value info-value mono">${d.last_detect_date}</span></div>
                                            ${d.description_url !== 'N/A' ? `<div><a href="${d.description_url}" target="_blank" class="source-link">[ ОПИСАНИЕ -> ]</a></div>` : ''}
                                        </div>
                                    `).join('')}
                                </div>
                            </div>
                        `;
                    }

                    // Динамический анализ
                    if (source.dynamic_analysis) {
                        const da = source.dynamic_analysis;
                        
                        if (da.detections && da.detections.length > 0) {
                            html += `
                                <div class="info-block threat-block">
                                    <h5 class="info-block-title">🔍 ДИНАМИЧЕСКИЙ АНАЛИЗ - ОБНАРУЖЕНИЯ</h5>
                                    <div class="stat-grid">
                                        ${da.detections.map(d => `
                                            <div class="stat"><span class="stat-label">${d.Zone === 'Red' ? 'ВРЕДОНОСНЫЕ' : 'РЕКЛАМНОЕ ПО'}</span><span class="stat-value ${d.Zone === 'Red' ? 'danger' : 'warning'}">${d.Count}</span></div>
                                        `).join('')}
                                    </div>
                                </div>
                            `;
                        }

                        if (da.suspicious_activities && da.suspicious_activities.length > 0) {
                            html += `
                                <div class="info-block threat-block">
                                    <h5 class="info-block-title">⚠️ ПОДОЗРИТЕЛЬНЫЕ ДЕЙСТВИЯ</h5>
                                    <div class="stat-grid">
                                        ${da.suspicious_activities.map(s => `
                                            <div class="stat"><span class="stat-label">${s.Zone === 'Red' ? 'ВЫСОКИЙ' : s.Zone === 'Yellow' ? 'СРЕДНИЙ' : 'НИЗКИЙ'}</span><span class="stat-value ${s.Zone === 'Red' ? 'danger' : s.Zone === 'Yellow' ? 'warning' : 'safe'}">${s.Count}</span></div>
                                        `).join('')}
                                    </div>
                                </div>
                            `;
                        }

                        if (da.extracted_files && da.extracted_files.length > 0) {
                            html += `
                                <div class="info-block file-block">
                                    <h5 class="info-block-title">📁 ИЗВЛЕЧЁННЫЕ ФАЙЛЫ</h5>
                                    <div class="stat-grid">
                                        ${da.extracted_files.map(f => `
                                            <div class="stat"><span class="stat-label">${f.Zone === 'Red' ? 'ВРЕДОНОСНЫЕ' : f.Zone === 'Yellow' ? 'РЕКЛАМНОЕ ПО' : f.Zone === 'Green' ? 'БЕЗОПАСНЫЕ' : 'НЕ ОПРЕДЕЛЕНО'}</span><span class="stat-value ${f.Zone === 'Red' ? 'danger' : f.Zone === 'Yellow' ? 'warning' : f.Zone === 'Green' ? 'safe' : 'warning'}">${f.Count}</span></div>
                                        `).join('')}
                                    </div>
                                </div>
                            `;
                        }

                        if (da.network_activities && da.network_activities.length > 0) {
                            html += `
                                <div class="info-block file-block">
                                    <h5 class="info-block-title">🌐 СЕТЕВАЯ АКТИВНОСТЬ</h5>
                                    <div class="stat-grid">
                                        ${da.network_activities.map(n => `
                                            <div class="stat"><span class="stat-label">${n.Zone === 'Red' ? 'ОПАСНЫЕ' : n.Zone === 'Yellow' ? 'РЕКЛАМНОЕ ПО' : n.Zone === 'Green' ? 'БЕЗОПАСНЫЕ' : 'НЕ ОПРЕДЕЛЕНО'}</span><span class="stat-value ${n.Zone === 'Red' ? 'danger' : n.Zone === 'Yellow' ? 'warning' : n.Zone === 'Green' ? 'safe' : 'warning'}">${n.Count}</span></div>
                                        `).join('')}
                                    </div>
                                </div>
                            `;
                        }

                        if (da.triggered_rules && da.triggered_rules.length > 0) {
                            html += `
                                <div class="info-block threat-block">
                                    <h5 class="info-block-title">🚨 СРАБОТАВШИЕ ПРАВИЛА (SNORT/SURICATA)</h5>
                                    <div class="names-block">
                                        ${da.triggered_rules.map(r => `
                                            <div style="margin-bottom: 5px; padding: 5px; background: rgba(0,0,0,0.3); border-left: 3px solid ${r.Zone === 'Red' ? 'var(--cp-red)' : 'var(--cp-yellow)'};">
                                                <span class="stat-value ${r.Zone === 'Red' ? 'danger' : 'warning'}">${r.RuleName}</span>
                                            </div>
                                        `).join('')}
                                    </div>
                                </div>
                            `;
                        }
                    }
                }
            } else if (source.source === 'AbuseIPDB') {
                const scoreClass = source.abuse_confidence > 50 ? 'danger' : (source.abuse_confidence > 0 ? 'warning' : 'safe');
                html += `
                    <div class="stat-grid">
                        <div class="stat"><span class="stat-label">ABUSE SCORE</span><span class="stat-value ${scoreClass}">${source.abuse_confidence}%</span></div>
                        <div class="stat"><span class="stat-label">REPORTS</span><span class="stat-value">${source.reports}</span></div>
                        <div class="stat"><span class="stat-label">COUNTRY</span><span class="stat-value">${source.country}</span></div>
                        <div class="stat"><span class="stat-label">ISP</span><span class="stat-value info-value">${source.isp || 'N/A'}</span></div>
                        <div class="stat"><span class="stat-label">USAGE TYPE</span><span class="stat-value info-value">${source.usageType || 'N/A'}</span></div>
                    </div>
                `;
            }
            
            if (source.url) {
                html += `<a href="${source.url}" target="_blank" class="source-link">[ ПОЛУЧИТЬ ПОЛНЫЙ ОТЧЕТ -> ]</a>`;
            }
            html += `</div>`;
        }
    });
    
    results.innerHTML = html;
}

document.getElementById('indicator').addEventListener('keypress', function(e) {
    if (e.key === 'Enter') analyzeIndicator();
});