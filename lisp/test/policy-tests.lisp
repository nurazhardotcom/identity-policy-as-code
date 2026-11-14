;;;; policy-tests.lisp --- one-for-one coverage of policy/iam_guard_test.rego
;;;; plus the fail-closed edges that Rego cannot express without a parser.

(in-package #:identity-policy-as-code/tests)

(defun deny-of (json-text)
  (ipac-policy:deny-messages (ipac-json:parse json-text)))

(defun deny-count (json-text)
  (length (deny-of json-text)))

(deftest policy-fixture-shapes
  (is (plusp (deny-count (file-contents (fixture-path "vulnerable.tfplan.json")))))
  (is (zerop (deny-count (file-contents (fixture-path "clean.tfplan.json"))))))

(deftest policy-wildcard-action
  (is (equal '("wildcard action granted to role 'x'")
             (deny-of "{\"role_permissions\":[{\"role\":\"x\",\"actions\":[\"*\"],\"resources\":[]}],\"inline_policies\":[]}"))))

(deftest policy-wildcard-resource
  (is (equal '("wildcard resource bound to role 'x'")
             (deny-of "{\"role_permissions\":[{\"role\":\"x\",\"actions\":[\"s3:Get\"],\"resources\":[\"*\"]}],\"inline_policies\":[]}"))))

(deftest policy-inline-policy-flagged
  (is (equal '("inline IAM policy attached to principal 'p'")
             (deny-of "{\"role_permissions\":[],\"inline_policies\":[{\"principal\":\"p\",\"attached\":true}]}"))))

(deftest policy-benign-wildcard-suffix-allowed
  (is (zerop (deny-count
              "{\"role_permissions\":[{\"role\":\"x\",\"actions\":[\"s3:Get\"],\"resources\":[\"arn:aws:s3:::bucket/*\"]}],\"inline_policies\":[]}"))))

(deftest policy-required-sections
  (is (equal '("input missing required section 'role_permissions'")
             (deny-of "{\"inline_policies\":[]}")))
  (is (equal '("input missing required section 'inline_policies'")
             (deny-of "{\"role_permissions\":[]}")))
  (is (zerop (deny-count "{\"role_permissions\":[],\"inline_policies\":[]}")))
  (is (equal '("input section 'role_permissions' is null")
             (deny-of "{\"role_permissions\":null,\"inline_policies\":[]}")))
  (is (equal '("input section 'inline_policies' is null")
             (deny-of "{\"role_permissions\":[],\"inline_policies\":null}")))
  (is (equal '("input section 'inline_policies' is null"
               "input section 'role_permissions' is null")
             (deny-of "{\"role_permissions\":null,\"inline_policies\":null}")))
  (is (equal '("input missing required section 'inline_policies'"
               "input missing required section 'role_permissions'")
             (deny-of "{}"))))

(deftest policy-service-wildcard-action-allowed-on-scoped-resource
  (is (zerop (deny-count
              "{\"role_permissions\":[{\"role\":\"ops\",\"actions\":[\"ec2:*\"],\"resources\":[\"arn:aws:ec2:*:*:instance/*\"]}],\"inline_policies\":[]}"))))

(deftest policy-service-wildcard-denied-via-unbounded-resource
  ;; Pinned to the exact message so rule attribution cannot silently change.
  (is (equal '("wildcard resource bound to role 'ops'")
             (deny-of "{\"role_permissions\":[{\"role\":\"ops\",\"actions\":[\"ec2:*\"],\"resources\":[\"*\"]}],\"inline_policies\":[]}"))))

(deftest policy-empty-names-still-reported
  (is (equal '("wildcard action granted to role ''")
             (deny-of "{\"role_permissions\":[{\"role\":\"\",\"actions\":[\"*\"],\"resources\":[]}],\"inline_policies\":[]}")))
  (is (equal '("inline IAM policy attached to principal ''")
             (deny-of "{\"role_permissions\":[],\"inline_policies\":[{\"principal\":\"\",\"attached\":true}]}")))
  (is (zerop (deny-count
              "{\"role_permissions\":[{\"role\":\"\",\"actions\":[\"s3:GetObject\"],\"resources\":[\"arn:aws:s3:::build-artifacts/*\"]}],\"inline_policies\":[]}"))))

(deftest policy-duplicate-findings-collapse
  (is (= 1 (deny-count "{\"role_permissions\":[{\"role\":\"dup\",\"actions\":[\"*\",\"*\"],\"resources\":[]}],\"inline_policies\":[]}")))
  (is (= 1 (deny-count "{\"role_permissions\":[{\"role\":\"dup\",\"actions\":[\"s3:Get\"],\"resources\":[\"*\",\"*\"]}],\"inline_policies\":[]}")))
  (is (= 1 (deny-count "{\"role_permissions\":[{\"role\":\"dup\",\"actions\":[\"*\"],\"resources\":[]},{\"role\":\"dup\",\"actions\":[\"*\"],\"resources\":[]}],\"inline_policies\":[]}")))
  (is (= 2 (deny-count "{\"role_permissions\":[{\"role\":\"a\",\"actions\":[\"*\"],\"resources\":[]},{\"role\":\"b\",\"actions\":[\"*\"],\"resources\":[]}],\"inline_policies\":[]}"))))

(deftest policy-verdict-helpers
  (is (ipac-policy:violation?
       (ipac-json:parse "{\"role_permissions\":[{\"role\":\"x\",\"actions\":[\"*\"],\"resources\":[]}],\"inline_policies\":[]}")))
  (is-not (ipac-policy:violation?
           (ipac-json:parse "{\"role_permissions\":[],\"inline_policies\":[]}")))
  (let ((decision (ipac-policy:decision (ipac-json:parse "{\"role_permissions\":[],\"inline_policies\":[]}"))))
    (is (eq (cdr (assoc :allowed decision)) t))
    (is (null (cdr (assoc :violations decision))))))

(deftest policy-fail-closed-on-wrong-shapes
  ;; A JSON array body has neither section key: both are "missing".
  (is (= 2 (length (ipac-policy:deny-messages (ipac-json:parse "[]")))))
  ;; Non-array sections are not evidence of an empty, clean policy: the
  ;; section exists, so Rule 1-3 see no roles, and no section denial fires.
  ;; This matches Rego: "role_permissions": {} is defined (iterating yields
  ;; nothing), so no deny is produced. Pinned here to keep the port honest.
  (is (zerop (deny-count "{\"role_permissions\":{},\"inline_policies\":{}}"))))
