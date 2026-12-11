"""Targeted real Chromium tests against an offline mocked router document."""
from pathlib import Path
import sys
from playwright.sync_api import sync_playwright
with sync_playwright() as p:
    browser=p.chromium.launch(executable_path='/usr/bin/chromium',args=['--no-sandbox'])
    page=browser.new_page(viewport={'width':1280,'height':1000})
    errors=[];page.on('pageerror',lambda err:errors.append(str(err)))
    page.set_content(Path(sys.argv[1]).read_text(),wait_until='domcontentloaded',timeout=8000)
    page.locator('.ip-root').wait_for(timeout=6000)
    page.wait_for_timeout(400)
    assert page.locator('.ip-state-button').bounding_box()['height']==page.locator('.ip-status-guard').bounding_box()['height']
    page.get_by_role('button',name='切换记录',exact=True).click()
    assert '故障自动转移' in page.locator('dialog[open]').inner_text()
    page.locator('dialog[open]').get_by_role('button',name='关闭',exact=True).last.click()
    page.get_by_role('button',name='设置',exact=True).click()
    search=page.get_by_role('searchbox',name='搜索局域网接口')
    search.wait_for(timeout=4000);search.fill('eth0')
    assert 'eth0' in page.locator('[data-option=lan]').inner_text()
    page.get_by_role('button',name='取消',exact=True).click()
    page.evaluate('''async()=>{st.strict_exit={enabled:true,blocked:true,approved:'198.51.100.80',current:geo.ip,challenge:'a'.repeat(32),stamp:Math.floor(Date.now()/1000),reason:'公网出口变化，等待确认'};st.exit_ip={ok:true,geo,stamp:Math.floor(Date.now()/1000)};await update()}''')
    confirm=page.get_by_role('button',name='确认本次放行',exact=True)
    confirm.wait_for(timeout=4000)
    address=page.locator('.ip-addr.ip-bad');assert address.count()==1
    assert '198.51.100.80' in address.get_attribute('title') and '203.0.113.18' in address.get_attribute('title')
    assert page.locator('.ip-state-button').inner_text()=='出口锁定'
    confirm.click();page.wait_for_timeout(350)
    assert page.locator('.ip-state-button').inner_text()=='运行正常'
    assert confirm.count()==0
    page.evaluate('''async()=>{st.strict_exit={enabled:true,blocked:true,approved:geo.ip,current:null,reason:'公网出口检测失败，保持锁定'};st.exit_ip={ok:false,message:'查询失败',retry_at:Math.floor(Date.now()/1000)+30,failures:1};await update()}''')
    assert confirm.count()==0
    assert page.locator('.ip-state-button').inner_text()=='出口锁定'
    print('PASS status height; switch history; interface search; changed IP red + tooltip + exact approval; unknown IP cannot be approved')
    assert not errors,errors
    browser.close()
