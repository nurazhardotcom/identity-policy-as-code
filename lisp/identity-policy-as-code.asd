;;;; identity-policy-as-code.asd --- zero-dependency IAM deny-set gate.
;;;;
;;;; Pure ANSI Common Lisp + uiop + sb-ext. No Quicklisp, no third-party
;;;; systems. `sbcl --no-userinit --script lisp/build.lisp` builds bin/identity-policy-as-code.

(asdf:defsystem "identity-policy-as-code"
  :description "Deterministic IAM deny-set gate over normalized Terraform-plan JSON (pure SBCL)."
  :version "0.2.0"
  :author "Nur Azhar"
  :license "MIT"
  :depends-on ()
  :serial t
  :components ((:module "src"
                :serial t
                :components ((:file "json")
                             (:file "policy")
                             (:file "plan")
                             (:file "report")
                             (:file "cli"))))
  :in-order-to ((test-op (test-op "identity-policy-as-code/tests"))))

(asdf:defsystem "identity-policy-as-code/tests"
  :description "Self-contained test suite for identity-policy-as-code."
  :depends-on ("identity-policy-as-code")
  :serial t
  :components ((:module "test"
                :serial t
                :components ((:file "framework")
                             (:file "json-tests")
                             (:file "policy-tests")
                             (:file "plan-tests")
                             (:file "report-tests")
                             (:file "cli-tests")
                             (:file "parity-tests"))))
  :perform (test-op (operation component)
             (declare (ignore operation component))
             (let ((failures (funcall (read-from-string "identity-policy-as-code/tests:run-all-tests"))))
               (when (plusp failures)
                 (error "test suite failed: ~d failing test(s)" failures)))))
