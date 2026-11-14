;;;; parity-tests.lisp --- replay of tests/parity-vectors.json and fixtures.
;;;;
;;;; The vectors pin the expected deny sets. This suite replays every vector
;;;; through the Common Lisp engine and compares against the canonical sorted
;;;; expected set. It also asserts the fixtures produce the documented exit
;;;; classes.

(in-package #:identity-policy-as-code/tests)

(deftest parity-vector-file-is-well-formed
  (let ((document (vector-document)))
    (is (hash-table-p document))
    (is (eql (gethash "schema_version" document) 1))
    (is (string= (gethash "entrypoint" document) "iam/guard/deny"))
    (let ((vectors (gethash "vectors" document)))
      (is (vectorp vectors))
      (is (plusp (length vectors)))
      (let ((ids '()))
        (loop for vector across vectors
              do (let ((id (gethash "id" vector)))
                   (is (stringp id) "every vector has a string id")
                   (is-not (member id ids :test #'string=) (format nil "duplicate vector id ~a" id))
                   (push id ids)
                   (let ((expected (gethash "expected" vector)))
                     (is (and (vectorp expected) (every #'stringp expected))
                         (format nil "~a expected is a string array" id)))))))))

(deftest parity-vectors-match-the-common-lisp-engine
  (let* ((document (vector-document))
         (vectors (gethash "vectors" document)))
    (loop for vector across vectors
          do (let* ((id (gethash "id" vector))
                    (expected (sort (coerce (gethash "expected" vector) 'list) #'string<))
                    (fixture (gethash "fixture" vector))
                    (input (if (stringp fixture)
                               (ipac-plan:normalize (fixture-json fixture))
                               (ipac-plan:normalize (gethash "input" vector))))
                    (actual (ipac-policy:deny-messages input)))
               (is (equal expected actual)
                   (format nil "vector ~a: expected ~s, got ~s" id expected actual))))))

(deftest parity-fixture-exit-classes
  ;; clean -> allow (exit 0); vulnerable & missing-sections -> deny (exit 1).
  (is (null (ipac-policy:deny-messages
             (ipac-plan:normalize (fixture-json "clean.tfplan.json")))))
  (is (plusp (length (ipac-policy:deny-messages
                      (ipac-plan:normalize (fixture-json "vulnerable.tfplan.json"))))))
  (is (equal '("input missing required section 'inline_policies'")
             (ipac-policy:deny-messages
              (ipac-plan:normalize (fixture-json "missing-sections.tfplan.json"))))))

(deftest parity-vulnerable-fixture-exact-messages
  (is (equal '("inline IAM policy attached to principal 'svc-backup'"
               "wildcard action granted to role 'legacy-admin'"
               "wildcard resource bound to role 'legacy-admin'"
               "wildcard resource bound to role 'ops-oncall'")
             (ipac-policy:deny-messages
              (ipac-plan:normalize (fixture-json "vulnerable.tfplan.json"))))))

(deftest parity-run-vectors-helper
  (multiple-value-bind (results failed)
      (ipac-cli::run-vectors (gethash "vectors" (vector-document))
                             :base-directory *root*)
    (is (plusp (length results)))
    (is-not failed)
    (dolist (result results)
      (is (eq (getf result :status) :pass)
          (format nil "run-vectors helper: ~a" (getf result :id))))))
