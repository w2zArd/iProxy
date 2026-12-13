"""Exercise real shipped UI with synthetic data; no router or external requests."""
from pathlib import Path
import sys, os
from playwright.sync_api import sync_playwright,expect

with sync_playwright() as p:
    browser=p.chromium.launch(executable_path=os.environ.get('CHROME','/usr/bin/chromium'),args=['--no-sandbox'])
    page=browser.new_page(viewport={'width':1280,'height':900})
    errors=[];external=[]
    page.on('pageerror',lambda e:errors.append(str(e)))
    page.on('request',lambda r:external.append(r.url))
    page.on('dialog',lambda d:d.accept())
    page.set_content(Path(sys.argv[1]).read_text())
    def button(label):return page.get_by_role('button',name=label,exact=True)
    page.locator('.ip-root').wait_for()
    button('连接明细').click()
    dialog=page.get_by_role('dialog',name='实时连接明细')
    dialog.get_by_text('live.douyin.example',exact=True).wait_for()
    assert dialog.locator('tbody tr').count()==3
    filter=dialog.get_by_label('连接路径筛选')
    filter.select_option('proxy')
    dialog.get_by_text('cdn.example.test',exact=True).wait_for()
    assert dialog.locator('tbody tr').count()==1
    page.wait_for_timeout(4300)
    assert '/s' in dialog.locator('tbody tr td').nth(3).inner_text()
    filter.select_option('direct')
    dialog.get_by_text('live.douyin.example',exact=True).wait_for()
    assert dialog.locator('tbody tr').count()==2
    assert '系统旁路（近期）' in dialog.inner_text()
    assert '—' in dialog.locator('tbody tr').filter(has_text='系统旁路（近期）').locator('td').nth(3).inner_text()
    dialog.get_by_label('搜索连接').fill('live.douyin')
    expect(dialog.locator('tbody tr')).to_have_count(1)
    assert 'live.douyin.example' in dialog.inner_text()
    page.set_viewport_size({'width':375,'height':720})
    assert dialog.evaluate('(e)=>e.getBoundingClientRect().width<=window.innerWidth')
    dialog.get_by_role('button',name='完成',exact=True).click()
    dialog.wait_for(state='detached')
    count=page.evaluate("calls.filter(c=>c.method==='connections').length")
    page.wait_for_timeout(3500)
    assert count==page.evaluate("calls.filter(c=>c.method==='connections').length")
    button('清理 DNS 缓存').click()
    dialog=page.get_by_role('dialog',name='DNS 缓存维护')
    for label,scope in [('清理核心 DNS 缓存','core'),('清理路由器 DNS 缓存','router'),('清理全部本机 DNS 缓存','all')]:
        dialog.get_by_role('button',name=label,exact=True).click()
        expect(dialog.locator('.ip-msg')).to_contain_text('已')
        assert page.evaluate('(scope)=>calls.some(c=>c.method==="dnsclear"&&c.scope===scope)',scope)
    dialog.get_by_role('button',name='完成',exact=True).click()
    dialog.wait_for(state='detached')
    assert not errors,errors
    assert not external,external
    print('PASS: all / proxy / direct filters, per-connection rate, bypass unknown fields, search, mobile layout, stop polling on close, three DNS cache actions')
    browser.close()
