;;;; plan-tests.lisp --- Terraform-plan normalizer tests.

(in-package #:identity-policy-as-code/tests)

(defun norm (json-text)
  (ipac-plan:normalize (ipac-json:parse json-text)))

(defun norm-stringify (json-text)
  (ipac-json:stringify (norm json-text)))

(deftest plan-full-contract-keeps-null-sections
  (is (string= (norm-stringify "{\"role_permissions\":null,\"inline_policies\":null}")
               "{\"inline_policies\":null,\"role_permissions\":null}"))
  (is (string= (norm-stringify "{\"role_permissions\":null}")
               "{\"role_permissions\":null}"))
  (is (string= (norm-stringify "{\"inline_policies\":null}")
               "{\"inline_policies\":null}")))

(deftest plan-malformed-or-empty-convenience-fails-closed
  (is (string= (norm-stringify "{}") "{}"))
  (dolist (body '(                  "{\"role\":\"x\"}"
                  "{\"role\":\"x\",\"actions\":[\"*\"]}"
                  "{\"role\":\"x\",\"resources\":[]}"
                  "{\"role\":1,\"actions\":[\"*\"],\"resources\":[]}"
                  "{\"role\":null,\"actions\":[\"*\"],\"resources\":[]}"
                  "{\"principal\":\"svc\"}"
                  "{\"inline_attached\":\"false\"}"
                  "{\"inline_attached\":1}"))
    (is (string= (norm-stringify body)
                 "{\"inline_policies\":null,\"role_permissions\":null}")
        (format nil "convenience shape ~a must fail closed" body))))

(deftest plan-convenience-sections-may-be-independent
  (is (string= (norm-stringify "{\"principal\":\"svc\",\"inline_attached\":true}")
               "{\"inline_policies\":[{\"attached\":true,\"principal\":\"svc\"}],\"role_permissions\":[]}"))
  (is (string= (norm-stringify "{\"role\":\"x\",\"actions\":[\"*\"],\"resources\":[]}")
               "{\"inline_policies\":[],\"role_permissions\":[{\"actions\":[\"*\"],\"resources\":[],\"role\":\"x\"}]}")))

(deftest plan-preserves-the-full-convenience-shape
  (is (string= (norm-stringify
                "{\"role\":\"x\",\"actions\":[\"s3:GetObject\"],\"resources\":[\"arn:aws:s3:::bucket/*\"],\"principal\":\"svc\",\"inline_attached\":false}")
               (concatenate 'string
                            "{\"inline_policies\":[{\"attached\":false,\"principal\":\"svc\"}],"
                            "\"role_permissions\":[{\"actions\":[\"s3:GetObject\"],"
                            "\"resources\":[\"arn:aws:s3:::bucket/*\"],\"role\":\"x\"}]}"))))

(deftest plan-non-object-input-fails-closed
  (dolist (body '("null" "[]" "\"text\"" "12" "true"))
    (is (string= (ipac-json:stringify (ipac-plan:normalize (ipac-json:parse body)))
                 "{\"inline_policies\":null,\"role_permissions\":null}"))))

(deftest plan-convenience-is-evaluated-by-the-policy
  ;; A convenience request with a wildcard action must be denied by rule 1.
  (is (equal '("wildcard action granted to role 'x'")
             (ipac-policy:deny-messages
              (norm "{\"role\":\"x\",\"actions\":[\"*\"],\"resources\":[]}"))))
  ;; A well-formed convenience request with no violation allows.
  (is (null (ipac-policy:deny-messages
             (norm "{\"role\":\"x\",\"actions\":[\"s3:Get\"],\"resources\":[\"arn:aws:s3:::b/*\"],\"inline_attached\":false}"))))
  ;; Empty convenience objects become null sections and are denied.
  (is (= 2 (length (ipac-policy:deny-messages (norm "{}"))))))

(deftest plan-fixtures-normalize-to-contracts
  ;; Normalizing a full contract is the identity: the canonical re-emission of
  ;; the fixture equals the canonical re-emission of its normalization.
  (dolist (name '("clean.tfplan.json" "vulnerable.tfplan.json" "missing-sections.tfplan.json"))
    (let ((fixture (fixture-json name)))
      (is (string= (ipac-json:stringify (ipac-plan:normalize fixture))
                   (ipac-json:stringify fixture))
          name))))

(deftest plan-association-list-roundtrip
  (let ((value (ipac-json:parse "{\"a\":[1,{\"b\":true}],\"c\":null}")))
    (is (string= (ipac-json:stringify (ipac-plan:association-list->value
                                       (ipac-plan:value->association-list value)))
                 (ipac-json:stringify value)))))
