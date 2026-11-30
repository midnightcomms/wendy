@load base/frameworks/notice

module Wendy;

export {
    redef enum Notice::Type += { HTTP_Server_Error };
}

event http_reply(c: connection, version: string, code: count, reason: string)
    {
    if ( code >= 500 )
        NOTICE([$note=HTTP_Server_Error, $conn=c,
                $msg=fmt("HTTP %d response observed: %s", code, reason)]);
    }
