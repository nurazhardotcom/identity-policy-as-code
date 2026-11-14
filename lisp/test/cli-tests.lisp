;;;; cli-tests.lisp --- flag parsing, exit-code discipline, and no-exit paths.
;;;;
;;;; The CLI quits via UIOP:QUIT, which cannot be intercepted in-process
;;;; without an SBCL restart hook. Tests therefore cover: option parsing,
;;;; malformed-input failure paths (which exit before any UIOP:QUIT), the
;;;; in-process self-test command, and path resolution. Exit codes 0/1/2 for
;;;; real invocations are verified end-to-end by lisp/test/parity-tests.lisp
;;;; and scripts/verify.sh against the built binary.

(in-package #:identity-policy-as-code/tests)

(deftest cli-parses-options
  (let ((options (ipac-cli::parse-options '())))
    (is (eq (ipac-cli::options-format options) :json))
    (is-not (ipac-cli::options-quiet options))
    (is (null (ipac-cli::options-source options))))
  (let ((options (ipac-cli::parse-options '("--format" "sexp" "--quiet" "--source" "label"))))
    (is (eq (ipac-cli::options-format options) :sexp))
    (is (ipac-cli::options-quiet options))
    (is (string= (ipac-cli::options-source options) "label"))))

(deftest cli-rejects-bad-formats
  (signals ipac-cli::cli-exit (ipac-cli::parse-options '("--format" "yaml")))
  (signals ipac-cli::cli-exit (ipac-cli::parse-options '("--format")))
  (signals ipac-cli::cli-exit (ipac-cli::parse-options '("--source")))
  (signals ipac-cli::cli-exit (ipac-cli::parse-options '("--nope"))))

(deftest cli-command-dispatch
  (is (eq (ipac-cli::normalize-command "check") :check))
  (is (eq (ipac-cli::normalize-command "verify") :verify))
  (is (eq (ipac-cli::normalize-command "explain") :explain))
  (is (eq (ipac-cli::normalize-command "self-test") :self-test))
  (is (eq (ipac-cli::normalize-command "version") :version))
  (is (eq (ipac-cli::normalize-command "--help") :help))
  (is (null (ipac-cli::normalize-command "frobnicate"))))

(deftest cli-no-arguments-is-usage-error
  (is (eql (ipac-cli:run-main '()) ipac-cli:+exit-error+))
  (is (eql (ipac-cli:run-main '("frobnicate")) ipac-cli:+exit-error+)))

(deftest cli-help-and-version-exit-zero
  (is (eql (ipac-cli:run-main '("--help")) ipac-cli:+exit-pass+))
  (is (eql (ipac-cli:run-main '("version")) ipac-cli:+exit-pass+)))

(deftest cli-unreadable-plan-exits-two
  (signals ipac-cli::cli-exit
    (ipac-cli::command-check "/nonexistent/plan.tfplan.json"
                             (ipac-cli::make-options))))

(deftest cli-malformed-plan-exits-two
  (let ((path (root-path "lisp" "test" "malformed.tmp.json")))
    (with-open-file (stream path :direction :output :if-exists :supersede
                                 :if-does-not-exist :create)
      (write-string "not-json" stream))
    (unwind-protect
         (signals ipac-cli::cli-exit
           (ipac-cli::evaluate-source (namestring path) :source-label "malformed"))
      (ignore-errors (delete-file path)))))

(deftest cli-help-text-documents-the-contract
  (is (search "EXIT CODES" (ipac-cli::usage-string)))
  (is (search "0  pass / allow" (ipac-cli::usage-string)))
  (is (search "1  policy deny violation" (ipac-cli::usage-string)))
  (is (search "2  usage or runtime error" (ipac-cli::usage-string)))
  (is (search "role_permissions" (ipac-cli::usage-string))))

(deftest cli-vector-path-resolution
  (is (string= (ipac-cli::vector-file-path "explicit.json") "explicit.json"))
  (let ((default (ipac-cli::vector-file-path nil)))
    (when default
      (is (uiop:file-exists-p default)))
    (is (or (null default)
            (uiop:absolute-pathname-p (uiop:parse-native-namestring default))))))

(deftest cli-self-test-passes
  (is (eql (ipac-cli::command-self-test (ipac-cli::make-options)) 0)))
