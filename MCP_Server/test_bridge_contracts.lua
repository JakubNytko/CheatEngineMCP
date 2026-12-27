-- Run from the repository root with Lua 5.3. Never start a pipe or touch CE.
local dir=arg[0]:match("^(.*)[/\\]") or "."
local f=assert(io.open(dir.."/ce_mcp_bridge.lua","r"))
local src=f:read("*a"); f:close()
local patched,n=src:gsub("\nStartMCPBridge%(%)%s*$","\nreturn commandHandlers,ops,serverState,json,executeCommand")
assert(n==1,"unexpected startup marker")
local now,pid,x64=0,42,true
local E=setmetatable({
    os={time=os.time},print=function() end,
    getTickCount=function() return now end, inMainThread=function() return true end,
    getOpenedProcessID=function() return pid end, getOpenedProcessHandle=function() return pid+100 end,
    getAddressSafe=function(a) return tonumber(a) end, process="fixture.exe",
    targetIs64Bit=function() return x64 end, dbvm_initialized=function() return false end,
    enumModules=function() return {{Name="fixture.exe",Address=0x1000,Size=0x1000}} end,
    createTimer=function() return {destroy=function() end} end,
    createThread=function() return {terminate=function() end} end,
    bptExecute=0,bptWrite=1,bptAccess=2,bpmDebugRegister=1,
    fsmAligned=1,fsmNotAligned=0,rtRounded=0,getCEVersion=function() return 7.7 end
},{__index=_G})
E._G=E
for i,k in ipairs({"soExactValue","soValueBetween","soUnknownValue","soBiggerThan","soSmallerThan",
"soChanged","soUnchanged","soIncreasedValue","soDecreasedValue","soIncreasedValueBy","soDecreasedValueBy",
"vtByte","vtWord","vtDword","vtQword","vtSingle","vtDouble","vtString","vtByteArray","vtPointer"}) do E[k]=i end
local handlers,ops,state,json,direct=assert(load(patched,"bridge","t",E))()
local checks=0
local function eq(actual,expected)
    checks=checks+1
    assert(actual==expected,("expected %s, got %s"):format(tostring(expected),tostring(actual)))
end
local function call(name,p)
    return ops.dispatch(name,assert(handlers[name]),p or {},true)
end
local function tick(ms)
    now=now+ms
    state.timer.OnTimer()
end
local function finish(marker,ms)
    assert(marker.pending)
    tick(ms or 50)
    return assert(marker.pending.result,"no final reply")
end
local keys=0
for name,handler in pairs(handlers) do
    keys=keys+1
    local bad=ops.dispatch(name,function() return {success=false} end,{scan_id="unused"},true)
    eq(bad.error_code,"INTERNAL_ERROR")
    assert(bad.error~="")
    eq(type(handler),"function")
end
eq(keys,198)
local budget={rate=2,burst=1}
local function admitted() return {success=true} end
eq(ops.dispatch("ping",admitted,{},true,budget).success,true)
eq(ops.dispatch("ping",error,{},true,budget).error_code,"RATE_LIMITED")
now=now+499
eq(ops.dispatch("ping",error,{},true,budget).error_code,"RATE_LIMITED")
now=now+1
eq(ops.dispatch("ping",admitted,{},true,budget).success,true)
eq(call("get_scan_results_by_id").error_code,"INVALID_PARAMS")
eq(call("next_scan_by_id").error_code,"INVALID_PARAMS")
local sanitized=ops.normalize({success=false,error_code="INTERNAL_ERROR",error="private",details="private"})
eq(sanitized.error,"Internal bridge error"); eq(sanitized.details,nil)
eq(ops.normalize({success=false,error_code="CE_API_ERROR",error="private.lua:40: secret"}).error,"Bridge operation failed")
local realPing=handlers.ping
handlers.ping=function() error("private path\nmarker") end
local thrown=json.decode(direct('{"method":"ping","id":13}'))
eq(thrown.id,13); eq(thrown.error.code,-32603); eq(thrown.error.message,"Internal bridge error")
handlers.ping=realPing
eq(json.decode(direct('{"method":"scan_all","id":9}')).result.error_code,"CE_API_UNAVAILABLE")
eq(json.decode(direct('{"method":"no_such_tool","id":4}')).error.code,-32601)
E.StartMCPBridge()
tick(50)
pid=0
eq(call("ping").process_name,nil)
eq(call("ping").dbvm_loaded,false)
for _,name in ipairs({"scan_all","search_string","batch_read","next_scan","set_breakpoint","scan_pointers_to"}) do
    local r=call(name)
    eq(r.error_code,"NO_PROCESS"); assert(r.hint)
end
pid=42
eq(call("ping").process_name,"fixture.exe")
eq(call("search_string",{string=""}).error_code,"INVALID_PARAMS")
eq(call("get_scan_results").error_code,"NOT_FOUND")
local current,done,addresses,freed,failed=nil,false,{"1004","2000"},0,false
local buffer={}
for i=0,127 do buffer[0x1000+i]=i end
E.readBytes=function(a,n)
    local b={}
    for i=1,n do b[i]=buffer[a+i-1] or 0x90 end
    return b
end
E.createMemScan=function()
    local ms={ErrorString=""}
    ms.firstScan=function(...)
        current=ms
        ms.args={...}
        if ms.args[6]==0x1001 then ms.probe=true end
    end
    ms.nextScan=function() assert(ms.fl and ms.closed); current=ms end
    ms.waitTillDone=function() return ms.probe or done end
    ms.getProgress=function() return {TotalAddressesToScan=150} end
    ms.terminateScan=function(force) eq(force,false); ms.terminated=true end
    ms.destroy=function() assert(not ms.fl and not ms.destroyed); ms.destroyed=true; freed=freed+1 end
    return ms
end
E.createFoundList=function(ms)
    ms.fl=true
    local values=ms.probe and {"1020"} or addresses
    return {
        deinitialize=function() ms.closed=true end,
        initialize=function() if failed then error("injected initialize") end end,
        getAddress=function(i) return values[i+1] end,
        getCount=function() return #values end,getValue=function() return "1" end,
        destroy=function() assert(ms.fl); ms.fl=false end
    }
end
addresses={"1004","1FFC","2000"}
local first=call("start_scan",{value="1",module="FIXTURE.exe"})
eq(first.status,"running")
eq(current.args[6],4096); eq(current.args[7],8191)
eq(call("poll_scan",first).status,"running")
eq(call("ping").scan_id,first.scan_id)
eq(call("scan_all",{value="2"}).error_code,"BRIDGE_BUSY")
eq(call("get_scan_results").error_code,"BRIDGE_BUSY")
eq(call("open_process",{process_id_or_name="22"}).error_code,"BRIDGE_BUSY")
tick(50)
done=true; tick(50)
eq(call("poll_scan",first).count,2); eq(call("poll_scan",first).status,"completed")
eq(call("ping").last_scan_count,2)
eq(call("get_scan_results_by_id",first).scan_id,first.scan_id)
eq(call("get_scan_results").results[1].address,"0x1004")
addresses={"1004","2000"}
local bounded={value="1",start_address=0x1005,stop_address=0x2003,alignment="1"}
local second=finish(call("scan_all",bounded))
eq(second.count,1); assert(second.scan_id and second.scan_id~=first.scan_id)
eq(call("get_scan_results").results[1].address,"0x2000")
eq(call("get_scan_results_by_id",first).error_code,"NOT_FOUND")
eq(call("next_scan_by_id",{scan_id=first.scan_id,scan_type="unchanged"}).error_code,"NOT_FOUND")
eq(call("poll_scan",first).error_code,"NOT_FOUND")
eq(call("get_scan_results_by_id",second).results[1].address,"0x2000")
local refined=finish(call("next_scan_by_id",{scan_id=second.scan_id,scan_type="unchanged"}))
eq(refined.count,1); assert(refined.scan_id and refined.scan_id~=second.scan_id)
eq(call("get_scan_results_by_id",second).error_code,"NOT_FOUND")
eq(call("get_scan_results_by_id",refined).total,1)
pid=43
eq(call("get_scan_results_by_id",refined).error_code,"NOT_FOUND")
pid=42
eq(call("get_scan_results_by_id",refined).error_code,"NOT_FOUND")
local clock=E.os.time
E.os.time=function() return 100 end
local expiring=call("start_scan",{value="1",_scan_token="modern-token"})
eq(expiring.scan_id,"modern-token")
tick(50)
eq(call("get_scan_results_by_id",expiring).success,true)
E.os.time=function() return 3700 end
eq(call("get_scan_results_by_id",expiring).error_code,"NOT_FOUND")
eq(call("poll_scan",expiring).error_code,"NOT_FOUND")
E.os.time=clock
bounded.stop_address=0x2002
eq(finish(call("scan_all",bounded)).count,0)
eq(call("get_scan_results").total,0)
bounded.scan_option="unknown"
bounded.stop_address=0x100A
eq(finish(call("scan_all",bounded)).error_code,"CE_API_UNAVAILABLE")
for t,align in pairs({byte=1,word=2,dword=4,float=4,qword=8,double=8,string=1}) do
    local marker=call("scan_all",{value="1",type=t})
    eq(current.args[10],tostring(align)); eq(current.args[9],align==1 and 0 or 1)
    eq(finish(marker).count,2)
end
eq(call("poll_scan",first).error_code,"NOT_FOUND")
for _,bad in ipairs({{type="bad"},{alignment="3"},{start_address=4,stop_address=1},{module="m",stop_address=4}}) do
    bad.value="2"; eq(call("start_scan",bad).error_code,"INVALID_PARAMS")
end
local packed=call("scan_all",{value="1,2",scan_option="between",alignment="1",start_address="0",stop_address="0xFFFF"})
eq(current.args[9],0); eq(current.args[4],"1"); eq(current.args[5],"2")
eq(finish(packed).count,2)
failed=true
eq(finish(call("scan_all",{value="7"})).error_code,"SCAN_ERROR")
eq(call("get_scan_results").total,2)
failed=false
eq(finish(call("scan_all",{scan_option="unknown"})).count,150)
eq(call("get_scan_results").enumerable,false)
eq(finish(call("next_scan",{scan_type="changed"})).count,2)
failed=true
eq(finish(call("next_scan",{scan_option="unchanged"})).error_code,"SCAN_ERROR")
eq(call("get_scan_results").error_code,"NOT_FOUND")
failed=false; done=false
local lost=call("start_scan",{value="5"})
tick(120000)
eq(call("poll_scan",lost).error_code,"TIMEOUT"); eq(current.terminated,true)
eq(current.destroyed,nil); done=true; tick(50); eq(current.destroyed,true)
addresses={}
eq(finish(call("scan_all",{value="9"})).count,0)
addresses={"1004","2000","3000"}
E.readPointer=function(a) return ({[0x1004]=0xFF0,[0x2000]=0x1000})[a] end
for _,arch in ipairs({false,true}) do
    x64=arch
    local marker=call("scan_pointers_to",{target="0x1000",max_offset=16})
    eq(current.args[10],arch and "8" or "4")
    local r=finish(marker)
    eq(r.results[1].module_offset,4); eq(r.results[1].offset,16)
    eq(r.results[2].is_static,false); eq(r.results[2].offset,0)
    eq(r.results[3].error_code,"INVALID_ADDRESS")
    eq(call("ping").last_scan_count,0)
end
eq(finish(call("scan_pointers_to",{target="4096",offset=1,limit=1})).returned,1)
E.readQword=function() return 9007199254740993 end
local value=0
E.readInteger=function(a) if a==1 then return value end end
local entries={{address="1",type="dword"},{address="2",type="dword"},{address="3",type="qword"}}
entries[4]=entries[1]
local batch=call("batch_read",{entries=entries})
eq(batch.returned,4); eq(batch.results[2].error_code,"INVALID_ADDRESS")
eq(batch.results[3].value,"9007199254740993"); eq(batch.results[4].index,3)
eq(call("batch_read",json.decode('{"entries":[{"address":"1","type":"word"},null]}')).error_code,"INVALID_PARAMS")
local nulls=json.decode('{"entries":[{"address":"1","type":"word"},null,null]}')
eq(getmetatable(nulls.entries).length,3)
eq(call("batch_read",json.decode('{"entries":[{"address":"1","type":"word","extra":null}]}')).error_code,"INVALID_PARAMS")
eq(call("sample_addresses",{entries=entries,interval_ms=false}).error_code,"INVALID_PARAMS")
eq(call("get_scan_results",{offset=0.5}).error_code,"INVALID_PARAMS")
eq(call("start_scan",{value="1",alignment=false}).error_code,"INVALID_PARAMS")
eq(call("scan_pointers_to",{target=0x1000,limit=false}).error_code,"INVALID_PARAMS")
eq(call("prepare_hook",{address=0x1100,min_bytes=false}).error_code,"INVALID_PARAMS")
eq(call("sample_addresses",{entries=entries,_budget_ms=1000}).error_code,"TIMEOUT")
E.readFloat=function() return math.huge end
eq(call("batch_read",{entries={{address="1",type="float"}}}).results[1].error_code,"CE_API_ERROR")
local sample=call("sample_addresses",{entries=entries,duration_ms=300})
value=2; tick(100); value=8
local results=finish(sample,200).results
eq(results[1].changes,1); eq(results[1].missed,1); eq(results[1].max,8)
eq(results[2].success,false); eq(results[3].changes,0)
local stale=call("sample_addresses",{entries=entries})
pid=11; eq(finish(stale).error_code,"NO_PROCESS"); eq(call("ping").last_scan_count,nil)
pid=42
local native,callbacks={},{}
E.debug_getBreakpointList=function() return native end
E.debug_setBreakpoint=function(a,_,_,_,cb) native[a]=a; callbacks[a]=cb; return true end
E.debug_setBreakpointForThread=function(_,...) return E.debug_setBreakpoint(...) end
E.debug_removeBreakpoint=function(a) native[a]=nil; return true end
E.debug_isDebugging=function() return true end
local continued=0
E.debug_continueFromBreakpoint=function() continued=continued+1 end
E.RIP=0x1000
E.disassemble=function() return "fixture" end
native[800]=800
eq(call("set_breakpoint",{address=800}).error_code,"BRIDGE_BUSY")
local bp=call("set_breakpoint",{address=256,timeout_ms=1000})
eq(bp.slot,1)
callbacks[256](); continued=0
eq(call("get_breakpoint_hits",{id=bp.id}).total,1)
eq(call("get_breakpoint_hits",{id=bp.id,clear=false}).total,1)
eq(call("get_breakpoint_hits",{id=bp.id,clear=true}).total,1)
eq(call("get_breakpoint_hits",{id=bp.id}).total,0)
eq(call("set_write_breakpoint",{address=256}).error_code,"BRIDGE_BUSY")
for i=2,4 do eq(call("set_data_breakpoint",{address=256*i}).slot,i) end
eq(call("set_data_breakpoint",{address=4096}).error_code,"OUT_OF_RESOURCES")
tick(1000)
eq(call("get_breakpoint_hits",{id=bp.id}).error_code,"NOT_FOUND")
eq(call("clear_all_breakpoints").removed,3); eq(native[800],800)
eq(call("debug_set_breakpoint_for_thread",{thread_id=2,address=256}).slot,1)
eq(call("debug_remove_breakpoint_for_thread",{thread_id=2,address=256}).success,true)
local setter=E.debug_setBreakpoint
local scopedId={ID=1,DTID=23,PID=42}
E.debug_setBreakpoint=function(...) return setter(...),scopedId end
E.debug_removeBreakpointByID=function(arg)
    eq(arg,scopedId); native[256]=nil; return true
end
local owned=call("set_breakpoint",{address=256})
eq(call("remove_breakpoint",{id=owned.id}).success,true)
eq(native[800],800)
E.debug_setBreakpoint=setter
local trace=call("trace_access_once",{address=256,max_hits=2})
callbacks[256](); callbacks[256](); tick(50)
eq(trace.pending.result,nil)
E.RIP=0x1010; callbacks[256]()
local t=finish(trace)
eq(t.hit_count,2); eq(continued,3); eq(t.backend,"hardware"); eq(native[256],nil)
eq(finish(call("trace_access_once",{address=256,duration_ms=50})).hit_count,0)
local broken=call("trace_access_once",{address=256})
E.disassemble=function() error("injected") end; callbacks[256]()
eq(finish(broken).error_code,"CE_API_ERROR"); eq(continued,4); eq(native[256],nil)
E.disassemble=function() return "fixture" end
E.dbk_initialized=function() return true end
E.dbvm_initialized=function() return true end
E.dbk_getPhysicalAddress=function(a) return a end
local disabled=0
E.dbvm_watch_writes=function() return 0 end
E.dbvm_watch_disable=function() disabled=disabled+1; return true end
E.dbvm_watch_retrievelog=function() return {{RIP=4096},{RIP=4096}} end
local vm=finish(call("trace_access_once",{address=512,duration_ms=100}),100)
eq(vm.backend,"dbvm"); eq(vm.hit_count,1); eq(disabled,1)
eq(call("start_dbvm_watch",{address=256,timeout_ms=1000}).success,true)
eq(call("poll_dbvm_watch",{address=256}).cleared,false)
local clears=0
E.dbvm_watch_clearlog=function() clears=clears+1; return true end
eq(call("poll_dbvm_watch",{address=256,clear=false}).cleared,false); eq(clears,0)
eq(call("poll_dbvm_watch",{address=256}).cleared,true); eq(clears,1)
eq(call("poll_dbvm_watch",{address=256,clear=true}).cleared,true); eq(clears,2)
E.dbvm_watch_clearlog=nil
tick(1000); eq(disabled,2); eq(call("ping").active_dbvm_watches,0)
E.dbvm_watch_retrievelog=function() error("retrieval") end
eq(finish(call("trace_access_once",{address=256})).error_code,"CE_API_ERROR"); eq(disabled,3)
E.dbvm_watch_disable=function() return false end
eq(finish(call("trace_access_once",{address=256})).error_code,"CE_API_ERROR")
eq(call("ping").active_dbvm_watches,1)
E.dbvm_watch_disable=function() return true end
tick(50); eq(call("ping").active_dbvm_watches,0)
local xml="<CheatTable><CheatEntries>Ω</CheatEntries></CheatTable>"
local disposed=0
E.createMemoryStream=function()
    return {read=function(n) return {xml:byte(1,n)} end,destroy=function() disposed=disposed+1 end}
end
E.saveTable=function(s) s.Size=#xml; return true end
eq(call("export_table_xml").xml,xml)
E.saveTable=function(s) s.Size=1048577 end
eq(call("export_table_xml").error_code,"OUT_OF_RESOURCES")
E.saveTable=function() error("injected") end
eq(call("export_table_xml").error_code,"CE_API_ERROR")
eq(disposed,3)
E.saveTable=function(s) s.Size=1 end
xml=string.char(255)
eq(call("export_table_xml").error_code,"CE_API_ERROR")
E.saveTable=function(s) s.Size=20 end
eq(call("export_table_xml").error_code,"CE_API_ERROR")
E.saveTable=nil
eq(call("export_table_xml").error_code,"CE_API_UNAVAILABLE")
E.getMemoryProtection=function() return {x=true} end
E.getInstructionSize=function() return 1 end
local unsafe,valid=false,true
E.createDisassembler=function()
    local currentSite
    return {disassemble=function(a) currentSite=a end,
        getLastDisassembleData=function() return {address=currentSite,bytes={0x90},isJump=unsafe} end,
        destroy=function() disposed=disposed+1 end}
end
E.autoAssembleCheck=function(_,enable) return enable or valid end
local function review() return finish(call("prepare_hook",{address=0x1100})) end
addresses={"1100"}
local safe=review()
eq(safe.validated,true); assert(safe.skeleton:find("[DISABLE]",1,true))
unsafe=true; eq(review().skeleton,nil); unsafe=false
valid=false; eq(review().validated,false)
addresses={"1100","1110"}; eq(review().unique,false)
eq(ops.risk({bytes={0x48,0x8B,0x05,0,0,0,0}}),"rip_relative")
eq(disposed,9)
addresses={"1100"}; valid=true
local changed=call("prepare_hook",{address=0x1100})
buffer[0x1100]=1
eq(finish(changed).error_code,"SCAN_ERROR")
buffer[0x1100]=nil
eq(call("prepare_hook",{address=0x1FFF}).error_code,"INVALID_ADDRESS")
eq(call("prepare_hook",{address=0x1FFB}).pending~=nil,true)
tick(50)
eq(ops.risk({bytes={0xC3},isRet=true})~=nil,true)
E.inMainThread=function() return false end
tick(50)
eq(call("sample_addresses",{entries=entries}).error_code,"CE_API_UNAVAILABLE")
eq(call("start_scan",{value="2"}).error_code,"CE_API_UNAVAILABLE")
eq(call("scan_all",{value="2"}).success,true)
E.inMainThread=function() return true end
tick(50)
done=false
local live=call("start_scan",{value="1"})
eq(live.status,"running")
eq(E.StopMCPBridge(),false)
eq(current.destroyed,nil)
done=true; tick(50)
eq(state.timer,nil); eq(current.destroyed,true)
eq(E.StopMCPBridge(),true)
eq(native[800],800)
-- Exercise the real worker loop with cooperative stand-ins for blocking pipe calls.
local function shutdownFixture(connected)
    local thread={Terminated=false}
    local worker,closed,woken,waits=nil,0,0,0
    thread.terminate=function() thread.Terminated=true end
    E.createThread=function(run)
        worker=coroutine.create(function() run(thread) end)
        assert(coroutine.resume(worker))
        return thread
    end
    E.createPipe=function()
        return {
            Connected=true,
            acceptConnection=function() if not connected then coroutine.yield() end end,
            readBytes=function() coroutine.yield() end,
            destroy=function()
                assert(coroutine.running()==worker,"pipe destroyed from wrong thread")
                closed=closed+1
            end
        }
    end
    E.connectToPipe=function()
        woken=woken+1
        assert(coroutine.resume(worker))
        return {destroy=function() end}
    end
    E.sleep=function() waits=waits+1 end
    E.StartMCPBridge()
    assert(state.workerPipe)
    eq(E.StopMCPBridge(),not connected)
    if connected then
        eq(woken,0); eq(closed,0); eq(waits,25)
        eq(E.StartMCPBridge(),false)
        assert(coroutine.resume(worker))
        eq(E.StopMCPBridge(),true)
    else
        eq(woken,1)
    end
    eq(closed,1); eq(state.workerPipe,nil); eq(coroutine.status(worker),"dead")
end
shutdownFixture(false)
shutdownFixture(true)
local attempts=0
local stranded={fl={destroy=function() attempts=attempts+1; error("destructor failed") end}}
eq(ops.disposeScan(stranded),false)
eq(ops.disposeScan(stranded),false)
eq(attempts,1)
eq(E.StopMCPBridge(),false)
eq(E.StartMCPBridge(),false)
print(checks.." bridge checks passed")
