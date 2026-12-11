"""Exercise responsive chart geometry and actual same-origin popup windows in Chromium.
The offline preview has mocked RPC, no router, and no remote requests. A secure
context is necessary for real Document PiP, so use a capability mock to test that
branch when running this about:blank fixture; never override security in product.
"""
from pathlib import Path
from playwright.sync_api import sync_playwright
import math, os, sys

html=Path(sys.argv[1]).read_text()
with sync_playwright() as p:
    browser=p.chromium.launch(executable_path=os.environ.get('CHROME'))
    page=browser.new_page(viewport={'width':1600,'height':1050})
    errors=[]; requests=[]
    page.on('pageerror',lambda e:errors.append(str(e)))
    page.context.on('request',lambda r:requests.append(r.url))
    page.set_content(html)
    page.locator('.ip-root').wait_for()
    page.wait_for_timeout(500)
    def check_charts(target):
        for result in target.locator('.ip-dns-trend').evaluate_all('''nodes=>nodes.filter(n=>n.getBoundingClientRect().width>0).map(n=>({w:n.clientWidth,h:n.clientHeight,v:n.viewBox.baseVal.width,vy:n.viewBox.baseVal.height,scale:[n.getScreenCTM().a,n.getScreenCTM().d],axis:[...n.querySelectorAll('text')].slice(0,3).map(t=>t.textContent),r:[...n.querySelectorAll('circle')].map(t=>{const b=t.getBoundingClientRect();return [b.width,b.height];})}))'''):
            assert abs(result['w']-result['v'])<=1 and abs(result['h']-result['vy'])<=1,result
            assert abs(result['scale'][0]-result['scale'][1])<.001,result
            assert len(set(result['axis']))==3,result
            for w,h in result['r']:assert abs(w-h)<.01,result
    # Inject small DNS health samples to reproduce the original duplicate-label case.
    page.evaluate('''()=>{st.dns_quality.samples=[{stamp:Math.floor(Date.now()/1000)-12,ms:.2,ok:true},{stamp:Math.floor(Date.now()/1000)-6,ms:.3,ok:true},{stamp:Math.floor(Date.now()/1000),ms:.2,ok:true}];return update();}''')
    page.wait_for_timeout(150)
    for width in [1600,900,375,1920]:
        page.set_viewport_size({'width':width,'height':1000});page.wait_for_timeout(200);check_charts(page)
        assert page.locator('.ip-dns-trend').first.locator('text').all_text_contents()[:3]==['0','0.2','0.4']
    print('PASS sub-millisecond ticks, uniform circles, pixel-size geometry at 375/900/1600/1920px')
    page.set_viewport_size({'width':1280,'height':1050})
    for label in ['实时流量','实时连接','出口状态','DNS 质量','综合监控']:
        page.get_by_role('button',name=label+'小窗',exact=True).press('Enter')
    assert page.locator('.ip-mini').count()==5
    assert page.locator('.ip-mini-all .ip-mini-trend').count()==2
    assert page.locator('.ip-mini-dns .ip-dns-trend').count()==1
    # Open two actual independent same-origin browser popup windows.
    def detach(kind):
        with page.expect_popup() as info:
            page.locator('.ip-mini-'+kind).get_by_role('button',name='弹出独立浏览器窗口',exact=True).press('Enter')
        child=info.value;child.on('pageerror',lambda e:errors.append(str(e)))
        child.locator('.ip-mini-'+kind).wait_for();return child
    a=detach('flow');b=detach('dns');assert a!=b and not a.is_closed() and not b.is_closed()
    assert page.locator('.ip-mini').count()==3
    assert '中转下载' in a.locator('body').inner_text();assert 'P95' in b.locator('body').inner_text()
    b.set_viewport_size({'width':550,'height':400});b.wait_for_timeout(250);check_charts(b)
    # Shared timer, no LuCI poll while detached. Check actual status call rate.
    page.locator('.ip-sample-select').select_option('1')
    page.wait_for_timeout(250)
    assert page.evaluate('update===null')
    getcount=lambda:page.evaluate("calls.filter(c=>c.object==='iproxy'&&c.method==='status').length")
    count=getcount();b.wait_for_timeout(3250);delta=getcount()-count
    assert 2<=delta<=4,delta
    assert '1 秒采样' in a.locator('.ip-mini-stamp').inner_text()
    assert '1 秒采样' in b.locator('.ip-mini-stamp').inner_text()
    # Return one window; other continues. Native close restores the remaining mini.
    a.get_by_role('button',name='返回网页内悬浮',exact=True).click();assert a.is_closed()
    page.locator('.ip-mini-flow').wait_for();assert page.evaluate('update===null')
    b.close();page.locator('.ip-mini-dns').wait_for();page.wait_for_timeout(150)
    assert page.evaluate('typeof update==="function"')
    assert page.locator('.ip-mini').count()==5
    print('PASS five mini types, two simultaneous real popups, shared one-second sampling, return and native close, chart resize')
    # Popup denied: remain inside. Test permission/availability branch with a mock only.
    page.evaluate('''()=>{window._origOpen=window.open;window.open=()=>null;}''')
    page.locator('.ip-mini-flow').get_by_role('button',name='弹出独立浏览器窗口',exact=True).press('Enter')
    assert '浏览器阻止弹窗' in page.locator('.ip-mini-flow .ip-mini-notice').inner_text()
    page.evaluate('''()=>{window.open=window._origOpen;Object.defineProperty(window,'isSecureContext',{configurable:true,value:true});window.documentPictureInPicture={requestWindow:()=>Promise.resolve(window.open('','_blank','popup,width=400,height=250'))};}''')
    # Reopen two minis so they reflect mock capability.
    for k,label in [('flow','实时流量'),('conn','实时连接')]:
        page.locator('.ip-mini-'+k).get_by_role('button',name='关闭'+label,exact=True).press('Enter')
        page.get_by_role('button',name=label+'小窗',exact=True).press('Enter')
    with page.expect_popup() as info:
        page.locator('.ip-mini-flow').get_by_role('button',name='浏览器画中画',exact=True).press('Enter')
    c=info.value;c.locator('.ip-mini-flow').wait_for()
    page.locator('.ip-mini-conn').get_by_role('button',name='浏览器画中画',exact=True).press('Enter')
    assert '仅支持一个' in page.locator('.ip-mini-conn .ip-mini-notice').inner_text()
    c.get_by_role('button',name='返回网页内悬浮',exact=True).click()
    assert c.is_closed();page.locator('.ip-mini-flow').wait_for()
    assert page.evaluate('typeof update==="function"')
    print('PASS blocked-popup and simulated PiP capability/single-window branch (not native PiP)')
    # Cleanup on main dashboard pagehide closes popup and stops polling.
    d=detach('exit');page.evaluate("window.dispatchEvent(new PageTransitionEvent('pagehide'))")
    page.wait_for_timeout(300);assert d.is_closed();assert page.locator('.ip-mini').count()==0
    assert page.evaluate('update===null')
    assert not errors,errors
    assert not requests,requests
    print('PASS dashboard cleanup, no additional outbound requests or JS errors')
    browser.close()
