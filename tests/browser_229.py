"""Offline browser test for the new controls and diagnostic view."""
from pathlib import Path
import os,sys
from playwright.sync_api import sync_playwright,expect
with sync_playwright() as p:
    browser=p.chromium.launch(executable_path=os.environ.get('CHROME','/usr/bin/chromium'),args=['--no-sandbox'])
    page=browser.new_page(viewport={'width':1280,'height':900});errors=[];requests=[]
    page.on('pageerror',lambda e:errors.append(str(e)));page.on('request',lambda r:requests.append(r.url))
    page.set_content(Path(sys.argv[1]).read_text());page.locator('.ip-root').wait_for()
    page.get_by_role('button',name='网络拓扑',exact=True).click()
    page.get_by_text('出口检测服务统计',exact=True).wait_for()
    page.get_by_text('断网事件记录',exact=True).wait_for()
    page.get_by_text('模拟 HTTPS / DNS 检测超时',exact=False).wait_for()
    page.keyboard.press('Escape')
    page.locator('.ip-state-button').first.click()
    page.locator('[data-option="kill_mode"]').wait_for()
    page.locator('[data-option="kill_mode"]').select_option('selective')
    page.locator('[data-option="exit_strategy"]').select_option('parallel')
    page.locator('[data-option="exit_workers"]').fill('2')
    page.locator('[data-option="exit_timeout"]').fill('12')
    page.locator('[data-option="exit_hourly_limit"]').fill('40')
    for key in ['ipify','aws','ipsb','icanhazip','ifconfig','ipinfo']:
        expect(page.locator('[data-option="exit_source_'+key+'"]').first).to_be_visible()
    assert not errors,errors
    assert not requests,requests
    print('PASS: selective guard controls, six provider controls, strategy/concurrency/timeout/quota inputs, topology diagnostics, offline only')
    browser.close()
