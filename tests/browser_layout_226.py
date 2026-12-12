"""Check the same-version layout correction against an offline mocked router page."""
from pathlib import Path
import sys, json
from playwright.sync_api import sync_playwright

html=Path(sys.argv[1]).read_text()
base='https://router.example.test/cgi-bin/luci/admin/services/iproxy'
with sync_playwright() as p:
    browser=p.chromium.launch(executable_path='/usr/bin/chromium',args=['--no-sandbox'])
    context=browser.new_context(viewport={'width':410,'height':720})
    # All navigation is served from the local preview; no actual router or public calls.
    context.route('**/*',lambda r:r.fulfill(status=200,content_type='text/html',body=html) if r.request.url.startswith(base) else r.abort())
    errors=[]
    for kind in ['all','exit','flow','conn','dns']:
        page=context.new_page();page.on('pageerror',lambda e:errors.append(str(e)))
        # Exercise the production standalone renderer using a synthetic query
        # parameter in the local preview fixture, without browser navigation.
        marker="function monitorParam(key){try{return new URL(window.location.href).searchParams.get(key);}catch(_){return null;}}"
        assert html.count(marker)==1
        fixture=html.replace(marker,"function monitorParam(key){return key==='iproxy-mini'?"+json.dumps(kind)+":null;}")
        fixture=fixture.replace("if(typeof location!=='undefined'&&new URLSearchParams(location.search).has('iproxy-mini'))return;","return; // layout fixture: standalone render is complete")
        page.set_content(fixture,wait_until='domcontentloaded',timeout=10000)
        page.locator('.ip-standalone').wait_for(timeout=5000)
        page.get_by_role('button',name='打开主面板',exact=True).wait_for(timeout=5000)
        assert page.locator('.ip-standalone-footer .ip-mini-dashboard').count()==1
        assert page.locator('.ip-mini-head .ip-mini-dashboard').count()==0
        assert page.locator('.ip-standalone-footer .ip-mini-dashboard').inner_text()=='打开主面板'
        for width in [320,375,410,550]:
            page.set_viewport_size({'width':width,'height':720})
            page.wait_for_timeout(100)
            if kind in ['all','exit']:
                ip=page.locator('.ip-mini-exit-head .ip-mini-address').bounding_box()
                btn=page.locator('.ip-mini-exit-head .ip-mini-detect').bounding_box()
                row=page.locator('.ip-mini-exit-head').bounding_box()
                assert ip and btn and row,(kind,width)
                assert btn['x']>=ip['x']+ip['width']-1,(kind,width,ip,btn)
                assert abs(btn['x']+btn['width']-row['x']-row['width'])<=1,(kind,width,btn,row)
                assert abs(ip['y']+ip['height']/2-btn['y']-btn['height']/2)<1.5,(kind,width)
                assert page.locator('.ip-mini-body .ip-mini-detect').count()==1
            if kind in ['flow','conn','all']:
                assert page.locator('.ip-mini-body .ip-mini-total').count()==(4 if kind=='all' else 2)
                assert float(page.locator('.ip-mini-total-value').first.evaluate('(e)=>parseFloat(getComputedStyle(e).fontSize)'))>=16
            assert page.locator('.ip-standalone').evaluate('(e)=>e.scrollWidth<=e.clientWidth+1'),(kind,width)
        page.close()
        print('PASS real browser '+kind+': footer action, right aligned IP action when applicable, totals and viewport widths 320/375/410/550')
    page=context.new_page();page.on('pageerror',lambda e:errors.append(str(e)))
    page.set_content(html,wait_until='domcontentloaded',timeout=10000)
    page.locator('.ip-root').wait_for(timeout=5000)
    assert page.locator('.ip-total-metric').count()==4
    for width in [375,900,1600]:
        page.set_viewport_size({'width':width,'height':1000});page.wait_for_timeout(100)
        assert page.locator('.ip-total-metric').first.evaluate('(e)=>parseFloat(getComputedStyle(e.querySelector(".ip-value")).fontSize)')>=25
    print('PASS real browser dashboard: prominent totals at 375/900/1600')
    assert not errors,errors
    browser.close()
