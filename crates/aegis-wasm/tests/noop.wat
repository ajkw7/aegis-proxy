;; A filter of the `proxy-filter` world that does nothing.
(component
    (core module $m
        ;; core
        (memory (export "mem") 1)
        (func (export "request") (result i32) (i32.const 0))
        (func (export "response"))
    )
    (core instance $i (instantiate $m))
    (type $response (record
        (field "status" u16)
        (field "headers" (list (tuple string string)))
        (field "body" (list u8))
    ))
    (type $action (variant (case "continue") (case "short-circuit" $response)))
    (func $request (result $action)
        (canon lift (core func $i "request") (memory (core memory $i "mem"))))
    (func $on_response (canon lift (core func $i "response")))
    (component $hooks
        (type $response_def (record
            (field "status" u16)
            (field "headers" (list (tuple string string)))
            (field "body" (list u8))
        ))
        (import "response-type" (type $response0 (eq $response_def)))
        (type $action_def (variant (case "continue") (case "short-circuit" $response0)))
        (import "action-type" (type $action0 (eq $action_def)))
        (import "request" (func $request (result $action0)))
        (import "response" (func $on_response))
        (export $response "local-response" (type $response0))
        (type $action1 (variant (case "continue") (case "short-circuit" $response)))
        (export $action "request-action" (type $action1))
        (export "on-request-headers" (func $request) (func (result $action)))
        (export "on-response-headers" (func $on_response))
    )
    (instance $out (instantiate $hooks
        (with "response-type" (type $response))
        (with "action-type" (type $action))
        (with "request" (func $request))
        (with "response" (func $on_response))
    ))
    (export "aegis:filter/hooks@0.1.0" (instance $out))
)
