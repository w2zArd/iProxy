'use strict';
'require baseclass';
'require rpc';

/* Per-dialog draft and package-scoped commits. No implicit apply across LuCI. */
var pkg='iproxy';
function call(method,params,expect) {
    return rpc.declare({object:'uci',method:method,params:['config'].concat(params||[]),expect:expect,reject:true});
}
var get=call('get',[],{values:{}}), set=call('set',['section','values']), del=call('delete',['section','options']),
    add=call('add',['type','values'],{section:''}), order=call('order',['sections']),
    changes=call('changes'), commit=call('commit'), revert=call('revert');
var access=rpc.declare({object:'session',method:'access',params:['scope','object','function'],expect:{access:false}});
function entries(x){return Object.values(x).sort(function(a,b){return a['.index']-b['.index'];});}
function values(row){
    var out={};
    Object.keys(row).forEach(function(k){
        if (k[0]!=='.' && k[0]!=='_' && row[k]!=null && row[k]!=='' &&
            (!Array.isArray(row[k]) || row[k].length)) out[k]=row[k];
    });
    return out;
}
function equal(a,b){return JSON.stringify(a)===JSON.stringify(b);}
function snapshot(config){
    return entries(config).map(function(row){
        return Object.keys(row).sort().map(function(k){return [k,row[k]];});
    });
}
return baseclass.extend({
    load:function(){return get(pkg);},
    writable:function(){return access('uci',pkg,'write').catch(function(){return false;});},
    draft:function(config){
        var copy=JSON.parse(JSON.stringify(config));
        return {main:copy.main,rows:entries(copy).filter(function(r){return r['.name']!=='main';})};
    },
    save:async function(base,draft){
        var pair=await Promise.all([get(pkg),changes(pkg)]);
        if (!equal(snapshot(pair[0]),snapshot(base))) throw new Error('配置已在其他窗口更改，请刷新页面后再操作。');
        var dirty=(pair[1]||{}).changes||{};
        if (Array.isArray(dirty)?dirty.length:(dirty[pkg]||[]).length) throw new Error('iProxy 有未提交的 LuCI 变更，请先应用或撤销。');
        var next=[draft.main].concat(draft.rows), kept=new Set(next.map(function(x){return x['.name'];}));
        var old=entries(base).map(function(x){return x['.name'];}), ids=[], touched=false;
        try {
            for (var removed of old) if(!kept.has(removed)){touched=true;await del(pkg,removed);}
            for (var row of next) {
                var id=row['.name'], after=values(row);
                if(!id){
                    touched=true;id=await add(pkg,row['.type'],after);
                    if(!id)throw new Error();
                } else {
                    var before=values(base[id]), drop=Object.keys(before).filter(function(k){return !(k in after);}), diff={};
                    Object.keys(after).forEach(function(k){if(!equal(after[k],before[k]))diff[k]=after[k];});
                    if(drop.length){touched=true;await del(pkg,id,drop);}
                    if(Object.keys(diff).length){touched=true;await set(pkg,id,diff);}
                }
                ids.push(id);
            }
            if(!equal(ids,old)){touched=true;await order(pkg,ids);}
            if(touched)await commit(pkg);
            return touched;
        } catch(e){
            if(touched)try{await revert(pkg);}catch(_){throw new Error('提交失败，无法确认是否撤回，请检查 LuCI 待应用的变更。');}
            throw new Error('iProxy 配置写入未完成。请检查 LuCI 的写入权限和存储空间。');
        }
    }
});
