"""Run the actual shipped JS in an offline preview with mocked LuCI RPCs."""
from playwright.sync_api import sync_playwright
from pathlib import Path
import os, sys
with sync_playwright() as p:
    browser=p.chromium.launch(executable_path=os.environ.get('CHROME'))
    page=browser.new_page(viewport={'width':1280,'height':1050})
    errors=[];external=[]
    page.on('pageerror',lambda e:errors.append(str(e)))
    page.on('request',lambda r:external.append(r.url) if not r.url.startswith('file:') else None)
    page.set_content(Path(sys.argv[1]).read_text())
    page.locator('.ip-root').wait_for()
    page.locator('.ip-exit-dns').get_by_text('198.51.100.40',exact=True).wait_for(timeout=10000)
    quality=page.locator('.ip-dns-quality')
    assert '8.3%' in quality.inner_text() and '未采集' in quality.inner_text()
    page.locator('.ip-dns-trend').wait_for()
    assert page.title()=='iProxy 2.2.2-r1 · 离线交互预览'
    assert 'iProxy 2.2.2-r1 正式版' in page.locator('.ip-end').inner_text()
    assert page.evaluate("calls.some(c=>c.object==='iproxy' && c.method==='status') && calls.some(c=>c.object==='uci' && c.method==='get' && c.config==='iproxy')")
    def button(label):
        return page.get_by_role('button',name=label,exact=True)
    def probe_count():
        return page.evaluate("calls.filter(c=>c.object==='iproxy' && ['selfreport','stack','timing'].includes(c.method)).length")
    cadence=page.locator('select.ip-sample-select[aria-label="采样间隔"]')
    assert cadence.input_value()=='2'
    assert cadence.locator('option').evaluate_all('(rows)=>rows.map(x=>x.value)')==['1','2','5','10','30']
    score=page.locator('.ip-public .ip-privacy .ip-pscore').filter(has_text='60%')
    score.wait_for(timeout=5000)
    assert probe_count()==3 and not page.locator('dialog[open]').count()
    tip=page.locator('.ip-ptip [role=tooltip]')
    page.locator('.ip-ptip').hover()
    tip.wait_for(state='visible')
    assert '操作系统' in tip.inner_text() and '握手时延' in tip.inner_text()
    button('伪装检测').click()
    report=page.locator('.ip-privacy-dialog')
    report.wait_for()
    for item in ['推测','Linux','macOS','206 ms','MSS']:
        assert item in report.inner_text(),item
    assert not page.locator('a[href]').count()
    button('关闭').click()
    page.evaluate('''()=>{window._rate=document.querySelector('.ip-rate');window._plot=document.querySelector('.ip-plot svg');window._legend=document.querySelector('.ip-legend');window._feed=document.querySelector('.ip-feed');}''')
    page.locator('.ip-legend').first.click()
    page.locator('.ip-plot svg').first.hover(position={'x':100,'y':60})
    page.locator('.ip-plot-tip').first.wait_for(state='visible')
    page.wait_for_timeout(2300)
    assert page.evaluate("_rate===document.querySelector('.ip-rate') && _plot===document.querySelector('.ip-plot svg') && _legend===document.querySelector('.ip-legend') && _feed===document.querySelector('.ip-feed')")
    assert page.locator('.ip-legend').first.get_attribute('aria-pressed')=='false'
    assert page.locator('.ip-plot-tip').first.is_visible()
    page.get_by_role('button',name='网络拓扑',exact=True).click()
    panel=page.locator('.ip-timing')
    assert '出口链路实测' in panel.inner_text() and '主检测站 · 最近 12 次成功' in panel.inner_text()
    assert panel.locator('.ip-time .ip-label').all_text_contents()==['202.5 ms','226.7 ms','24.2 ms','67 ms']
    page.evaluate("window._graph=document.querySelector('.ip-graph');window._tile=document.querySelector('.ip-tile')")
    page.wait_for_timeout(2300)
    assert page.evaluate("_graph===document.querySelector('.ip-graph') && _tile===document.querySelector('.ip-tile')")
    page.evaluate("async()=>{window._sample=st.metrics.window;st.metrics.window={count:1,p50_ms:18.5,fallback:true};await update();}")
    panel.get_by_text('备用检测站 · 最近 1 次成功',exact=True).wait_for()
    assert panel.locator('.ip-time .ip-label').all_text_contents()==['18.5 ms','—','—','—']
    page.evaluate("async()=>{delete st.metrics.window;await update();}")
    panel.get_by_text('等待成功采样',exact=True).wait_for()
    assert 'ms' not in panel.inner_text() and not panel.locator('.ip-time').count()
    page.evaluate("async()=>{st.metrics.window=_sample;await update();}")
    page.get_by_role('button',name='关闭',exact=True).click()
    page.get_by_role('button',name='设置',exact=True).click()
    page.get_by_role('button',name='分流与 DNS',exact=True).click()
    mode=page.locator('[data-option=dns_quality_mode]')
    mode.select_option('speed');mode.focus()
    page.wait_for_timeout(2300)
    assert mode.input_value()=='speed' and mode.evaluate('(n)=>n===document.activeElement')
    page.locator('[data-option=dns_consistency]').click()
    assert page.locator('[data-option=dns_consistency]').get_attribute('aria-checked')=='false'
    page.locator('[data-option=dns_optimize]').click();assert not mode.count()
    page.locator('[data-option=dns_optimize]').click();assert mode.input_value()=='speed'
    page.locator('[data-option=region]').select_option('CN')
    page.locator('[data-option=region_mode]').select_option('fast')
    assert page.locator('[data-option=region_mode]').input_value()=='fast'
    field=page.locator('[data-option=bootstrap_dns]');field.fill('192.168.0.1');field.focus()
    page.wait_for_timeout(2300)
    assert field.input_value()=='192.168.0.1' and field.evaluate('(n)=>n===document.activeElement')
    page.get_by_role('button',name='代理链路',exact=True).click()
    page.locator('[data-option=main_switch_policy]').select_option('custom')
    ping=page.locator('[data-option=main_switch_ping]');ping.fill('180');ping.focus()
    page.wait_for_timeout(2300)
    assert ping.input_value()=='180' and ping.evaluate('(n)=>n===document.activeElement')
    assert page.locator('[data-option=main_switch_interval]').input_value()=='300'
    assert page.locator('[data-option=main_switch_failures]').input_value()=='2'
    page.locator('[data-option=post_switch_policy]').select_option('custom')
    assert page.locator('[data-option=post_switch_cooldown]').input_value()=='120'
    assert page.locator('[data-option=main_switch_ping]').input_value()=='180'
    page.get_by_role('button',name='取消',exact=True).click()
    page.get_by_role('button',name='核心日志',exact=True).click();page.locator('.ip-core-log').wait_for();page.get_by_role('button',name='关闭',exact=True).click()
    assert probe_count()==3 and score.is_visible()
    if len(sys.argv)>2:page.screenshot(path=sys.argv[2],full_page=True)
    for title in ['实时流量','实时连接','出口状态']:
        button(title+'小窗').press('Enter')
    assert page.locator('.ip-mini').count()==3
    floating=page.locator('.ip-mini-exit')
    assert '60%' in floating.inner_text() and '203.0.113.18' in floating.inner_text()
    flow=page.locator('.ip-mini-flow')
    button('收起实时流量').click()
    assert flow.locator('.ip-mini-body').is_hidden()
    button('展开实时流量').click()
    assert flow.locator('.ip-mini-body').is_visible()
    handle=flow.locator('.ip-mini-drag')
    handle.press('ArrowLeft')
    assert flow.evaluate("n=>n.style.getPropertyValue('--mini-x').endsWith('px')")
    handle.press('Home')
    assert not flow.evaluate("n=>n.style.getPropertyValue('--mini-x')")
    handle.press('Escape')
    assert not flow.count()
    button('关闭实时连接').click()
    assert page.locator('.ip-mini').count()==1
    button('节点选择').click();button('后置落地').click();button('大阪 · 住宅 02').click()
    button('保存并应用').click()
    score.wait_for(state='detached',timeout=5000)
    assert probe_count()==3
    assert '60%' not in floating.inner_text() # new automatic lookup may return the same IP
    button('开始伪装检测').press('Enter');score.wait_for(timeout=5000)
    assert probe_count()==6
    button('模拟核心退出').click();score.wait_for(state='detached',timeout=5000)
    assert '核心已停止' in floating.inner_text() and '60%' not in floating.inner_text()
    button('模拟核心恢复').click();page.locator('.ip-head').get_by_text('运行正常',exact=True).wait_for()
    assert not score.count() and probe_count()==6
    button('关闭出口状态').click()
    assert not page.locator('.ip-mini').count()
    for seconds in [5,1,30,10,2]:
        cadence.select_option(str(seconds))
        assert page.evaluate('previewSeconds')==seconds
        assert cadence.input_value()==str(seconds)
    assert not errors,errors
    assert not external,external
    print('PASS: shipped JS with mocked RPC: release identity, UCI + RPC, privacy score, tooltip, report and invalidation, exit timings, fallback and no samples, public DNS resolver, chart DOM identity, legend selection, hover, source card identity, topology DOM identity, settings draft/focus, log dialog, regional mode, independent switching settings and draft; no external requests')
    browser.close()
