;;;; report-tests.lisp --- deterministic emitter tests.

(in-package #:identity-policy-as-code/tests)

(defun decision-for (json-text)
  (ipac-report:decision-object
   (ipac-policy:deny-messages (ipac-json:parse json-text))
   :source "fixture.json"))

(deftest report-json-shape-allow
  (is (string=
       (ipac-report:report-string
        (decision-for "{\"role_permissions\":[],\"inline_policies\":[]}"))
       (concatenate 'string
                    "{\"allowed\":true,\"denied\":false,"
                    "\"policy\":\"iam.guard/1.0.0 (common-lisp; parity: rego-1.21.0)\","
                    "\"source\":\"fixture.json\",\"violations\":[]}"))))

(deftest report-json-shape-deny-is-canonical
  (is (string=
       (ipac-report:report-string
        (decision-for "{\"role_permissions\":[{\"role\":\"b\",\"actions\":[\"*\"],\"resources\":[]},{\"role\":\"a\",\"actions\":[\"*\"],\"resources\":[]}],\"inline_policies\":null}"))
       (concatenate 'string
                    "{\"allowed\":false,\"denied\":true,"
                    "\"policy\":\"iam.guard/1.0.0 (common-lisp; parity: rego-1.21.0)\","
                    "\"source\":\"fixture.json\",\"violations\":["
                    "\"input section 'inline_policies' is null\","
                    "\"wildcard action granted to role 'a'\","
                    "\"wildcard action granted to role 'b'\"]}"))))

(deftest report-sexp-shape
  (is (string=
       (ipac-report:report-string
        (ipac-report:decision-object '("b msg" "a msg") :source "s")
        :format :sexp)
       (concatenate 'string
                    "((\"allowed\" . nil) (\"denied\" . t) "
                    "(\"policy\" . \"iam.guard/1.0.0 (common-lisp; parity: rego-1.21.0)\") "
                    "(\"source\" . \"s\") "
                    "(\"violations\" . (\"a msg\" \"b msg\")))"))))

(deftest report-emitting-is-newline-terminated
  (multiple-value-bind (out) (output-of
                              (lambda ()
                                (ipac-report:emit-report
                                 (ipac-report:decision-object '() :source "x"))))
    (is (char= (char out (1- (length out))) #\Newline))))

(deftest report-vector-summary
  (let ((object (ipac-report:vector-report-object
                 '((:id "a" :expected () :actual () :status :pass)
                   (:id "b" :expected ("m") :actual ("n") :status :fail)))))
    (let ((text (ipac-report:report-string object)))
      (is (search "\"summary\":{\"failed\":1,\"passed\":1,\"total\":2}" text))
      (is (search "\"allowed\":false" text))
      (is (search "\"id\":\"b\",\"status\":\"fail\"" text)))))
