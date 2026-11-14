;;;; cli.lisp --- command-line interface for identity-policy-as-code.
;;;;
;;;; Exit codes (stable, documented in README.md and --help):
;;;;   0  pass / allow            (or a successful non-gating command)
;;;;   1  policy deny violation   (the input violates iam.guard)
;;;;   2  usage or runtime error  (bad flags, unreadable/malformed input)
;;;;
;;;; A gate must never conflate "I could not read the plan" with "the plan is
;;;; clean": every path that cannot produce a verdict exits 2, never 0.

(defpackage #:ipac-cli
  (:use #:cl #:ipac-json)
  (:export #:main
           #:run-main
           #:+exit-pass+
           #:+exit-deny+
           #:+exit-error+
           #:cli-exit
           #:cli-exit-code))

(in-package #:ipac-cli)

(define-condition cli-exit (error)
  ((code :initarg :code :reader cli-exit-code)))

(defparameter +exit-pass+ 0)
(defparameter +exit-deny+ 1)
(defparameter +exit-error+ 2)

(defparameter +program-name+ "identity-policy-as-code")

(defparameter +usage+ "~a --- deterministic IAM deny-set gate (pure SBCL, zero dependencies)

USAGE
  ~:*~a <command> [options]

COMMANDS
  check <plan.json>       Evaluate a normalized Terraform-plan JSON file.
  check -                 Read the plan from standard input.
  verify [vectors.json]   Replay parity vectors, fail-closed on any mismatch.
  explain <plan.json>     Human-readable verdict and canonical deny set.
  self-test               Run the built-in policy self-tests (no fixtures).
  version                 Print the engine and policy version.
  help                    Print this text.

OPTIONS (all commands that emit a verdict)
  --format json|sexp      Output format. Default: json.
  --quiet                 Suppress the report; rely on the exit code only.
  --source <label>        Label reported in the \"source\" field.
  --help                  Print this text.
  --version               Print the engine version.

EXIT CODES
  0  pass / allow
  1  policy deny violation (input violates iam.guard)
  2  usage or runtime error (bad flags, unreadable or malformed input)

CONTRACT
  { \"role_permissions\": [ { \"role\": ..., \"actions\": [...], \"resources\": [...] } ],
    \"inline_policies\":  [ { \"principal\": ..., \"attached\": bool } ] }

  Wildcard actions (\"*\"), wildcard resources (\"*\"), attached inline
policies, and absent or null required sections are denied. The single-request
convenience shape (role/actions/resources, principal/inline_attached) is also
accepted. Empty lists are valid; absent or null sections are denials.

EXAMPLES
  ~:*~a check fixtures/vulnerable.tfplan.json ; echo $?
  ~:*~a check fixtures/clean.tfplan.json --format sexp
  terraform show -json plan.tfplan | jq .planned_values | ~:*~a check -
  ~:*~a verify tests/parity-vectors.json
")

(defstruct (options (:constructor make-options (&key (format :json) quiet source)))
  (format :json :type (member :json :sexp))
  (quiet nil :type boolean)
  (source nil :type (or null string)))

(defun usage-string ()
  (format nil +usage+ +program-name+))

(defun write-line-to (stream control &rest arguments)
  (apply #'format stream control arguments)
  (terpri stream)
  (finish-output stream))

(defun error-line (control &rest arguments)
  (apply #'write-line-to *error-output* control arguments))

(defun usage-error (control &rest arguments)
  "Signal a usage/runtime error: message + hint on stderr, exit 2."
  (apply #'error-line control arguments)
  (error-line "Run '~a --help' for usage." +program-name+)
  (error 'cli-exit :code +exit-error+))

(defun read-stream-string (stream)
  (with-output-to-string (out)
    (let ((buffer (make-string 8192)))
      (loop for count = (read-sequence buffer stream)
            while (plusp count)
            do (write-string buffer out :start 0 :end count)))))

(defun read-input-text (path)
  "Read PATH (or standard input when PATH is \"-\" or NIL). Signals a
condition-free NIL plus a reason on unreadable input."
  (cond ((or (null path) (string= path "-"))
         (values (read-stream-string *standard-input*) nil))
        (t
         (handler-case
             (values (uiop:read-file-string path :external-format :utf-8) nil)
           ((or error) (condition)
             (values nil (princ-to-string condition)))))))

(defun parse-plan (text source)
  "Parse TEXT as JSON. On failure, report a usage error and exit 2."
  (handler-case
      (ipac-json:parse text)
    (ipac-json:json-error (condition)
      (usage-error "error: ~a is not valid JSON: ~a"
                   source (ipac-json:json-error-message condition)))))

(defun parse-options (arguments)
  "Parse trailing option arguments. Unknown flags are usage errors."
  (let ((options (make-options)))
    (loop while arguments
          for argument = (pop arguments)
          do (cond ((string= argument "--format")
                    (let ((value (pop arguments)))
                      (cond ((null value) (usage-error "error: --format needs a value"))
                            ((string-equal value "json") (setf (options-format options) :json))
                            ((string-equal value "sexp") (setf (options-format options) :sexp))
                            (t (usage-error "error: unknown format '~a' (expected json or sexp)"
                                            value)))))
                   ((string= argument "--quiet")
                    (setf (options-quiet options) t))
                   ((string= argument "--source")
                    (let ((value (pop arguments)))
                      (unless value (usage-error "error: --source needs a value"))
                      (setf (options-source options) value)))
                   ((string= argument "--help")
                    (write-string (usage-string) *standard-output*)
                    (finish-output *standard-output*)
                    (error 'cli-exit :code +exit-pass+))
                   ((string= argument "--version")
                    (print-version)
                    (error 'cli-exit :code +exit-pass+))
                   (t (usage-error "error: unknown option '~a'" argument))))
    options))

(defun print-version ()
  (write-line-to *standard-output* "~a ~a" +program-name+ ipac-policy:*policy-version*))

;;; ---------------------------------------------------------------------------
;;; Commands
;;; ---------------------------------------------------------------------------

(defun evaluate-source (source &key (source-label "stdin"))
  "Read, parse, normalize and evaluate SOURCE. Returns (values MESSAGES TEXT)
where MESSAGES is the canonical deny set."
  (multiple-value-bind (text failure) (read-input-text source)
    (when failure
      (usage-error "error: cannot read '~a': ~a" source failure))
    (let ((messages (ipac-policy:deny-messages
                     (ipac-plan:normalize (parse-plan text source-label)))))
      (values messages text))))

(defun command-check (argument options)
  (when (null argument)
    (usage-error "error: check needs a plan file (or '-' for standard input)"))
  (let* ((label (or (options-source options)
                    (if (string= argument "-") "stdin" argument)))
         (messages (evaluate-source argument :source-label label)))
    (unless (options-quiet options)
      (ipac-report:emit-report
       (ipac-report:decision-object messages :source label)
       :format (options-format options)))
    (if (null messages) +exit-pass+ +exit-deny+)))

(defun command-explain (argument options)
  (when (null argument)
    (usage-error "error: explain needs a plan file (or '-' for standard input)"))
  (let* ((label (if (string= argument "-") "stdin" argument))
         (messages (evaluate-source argument :source-label label)))
    (unless (options-quiet options)
      (format *standard-output* "guard    : ~a~%" ipac-policy:*policy-version*)
      (format *standard-output* "input    : ~a~%" label)
      (format *standard-output* "verdict  : ~a~%" (if messages "DENY" "ALLOW"))
      (format *standard-output* "findings : ~d~%" (length messages))
      (dolist (message messages)
        (format *standard-output* "  - ~a~%" message))
      (finish-output *standard-output*))
    (if (null messages) +exit-pass+ +exit-deny+)))

(defun vector-file-path (argument)
  "Default vector path: $IPAC_ROOT/tests/parity-vectors.json, then
$PWD/tests/parity-vectors.json. NIL means the caller must pass a path."
  (or argument
      (let* ((root (or (uiop:getenv "IPAC_ROOT") (uiop:getcwd)))
             (candidate (merge-pathnames "tests/parity-vectors.json"
                                         (uiop:ensure-directory-pathname root))))
        (when (uiop:file-exists-p candidate)
          (namestring candidate)))))

(defun read-vector-document (path &key (source-label "tests/parity-vectors.json"))
  (multiple-value-bind (text failure) (read-input-text path)
    (when failure
      (usage-error "error: cannot read vectors: ~a" failure))
    (let ((document (parse-plan text source-label)))
      (unless (hash-table-p document)
        (usage-error "error: parity vectors must be a JSON object"))
      (let ((vectors (gethash "vectors" document)))
        (unless (and (vectorp vectors) (plusp (length vectors)))
          (usage-error "error: parity vector file contains no vectors"))
        (coerce (map 'list (lambda (vector) vector) vectors) 'vector)))))

(defun expected-messages (vector)
  "Validate a vector's EXPECTED field as a unique string array; return the
canonical sorted list, or signal a usage error (the reference is malformed)."
  (let ((expected (and (hash-table-p vector) (gethash "expected" vector))))
    (unless (and (vectorp expected) (every #'stringp expected))
      (usage-error "error: vector '~a' expected is not a string array"
                   (or (and (hash-table-p vector) (gethash "id" vector)) "?")))
    (when (/= (length expected) (length (remove-duplicates expected :test #'string=)))
      (usage-error "error: vector '~a' expected is not a unique string array"
                   (gethash "id" vector)))
    (sort (coerce expected 'list) #'string<)))

(defun vector-input (vector base-directory)
  "Resolve a vector's INPUT object or FIXTURE path (relative to BASE-DIRECTORY)."
  (let ((fixture (gethash "fixture" vector))
        (input (gethash "input" vector)))
    (cond ((stringp fixture)
           (let ((path (merge-pathnames fixture base-directory)))
             (multiple-value-bind (text failure) (read-input-text (namestring path))
               (when failure
                 (usage-error "error: vector '~a' cannot read fixture '~a': ~a"
                              (gethash "id" vector) fixture failure))
               (ipac-plan:normalize (parse-plan text (namestring path))))))
          ((nth-value 1 (gethash "input" vector))
           (ipac-plan:normalize input))
          (t (usage-error "error: vector '~a' has neither fixture nor input"
                          (gethash "id" vector))))))

(defun run-vectors (document &key (base-directory (uiop:getcwd)))
  "Evaluate every vector. Returns (values RESULTS FAILED-P)."
  (let ((results '())
        (failed 0))
    (loop for vector across document
          do (let* ((id (gethash "id" vector))
                    (expected (expected-messages vector))
                    (actual (ipac-policy:deny-messages
                             (vector-input vector base-directory)))
                    (passed (equal expected actual)))
               (unless passed (incf failed))
               (push (list :id (if (stringp id) id "?")
                           :expected expected
                           :actual actual
                           :status (if passed :pass :fail))
                     results)))
    (values (nreverse results) (plusp failed))))

(defun command-verify (argument options)
  (let* ((path (or (vector-file-path argument)
                   (usage-error "error: verify needs a vectors file (no default found)")))
         (document (read-vector-document path)))
    (multiple-value-bind (results failed)
        (run-vectors document :base-directory (or (and path (uiop:pathname-parent-directory-pathname
                                                              (uiop:pathname-directory-pathname
                                                               (uiop:parse-native-namestring path))))
                                                  (uiop:getcwd)))
      (unless (options-quiet options)
        (if (eq (options-format options) :sexp)
            (ipac-report:emit-report
             (ipac-report:vector-report-object results)
             :format :sexp)
            (progn
              (dolist (result results)
                (format *standard-output* "~a  ~a~%"
                        (if (eq (getf result :status) :pass) "OK  " "FAIL")
                        (getf result :id)))
              (ipac-report:emit-report
               (ipac-report:vector-report-object results)
               :format :json))))
      (if failed +exit-deny+ +exit-pass+))))

;;; ---------------------------------------------------------------------------
;;; Built-in self-test (no fixture files required)
;;; ---------------------------------------------------------------------------

(defun fixture (text)
  (ipac-plan:normalize (ipac-json:parse text)))

(defparameter +self-tests+
  '(("clean contract allows"
     . ("{\"role_permissions\":[{\"role\":\"ci\",\"actions\":[\"s3:GetObject\"],\"resources\":[\"arn:aws:s3:::b/*\"]}],\"inline_policies\":[{\"principal\":\"p\",\"attached\":false}]}"
        nil))
    ("bare wildcard action denies"
     . ("{\"role_permissions\":[{\"role\":\"x\",\"actions\":[\"*\"],\"resources\":[]}],\"inline_policies\":[]}"
        "wildcard action granted to role 'x'"))
    ("bare wildcard resource denies"
     . ("{\"role_permissions\":[{\"role\":\"x\",\"actions\":[\"s3:Get\"],\"resources\":[\"*\"]}],\"inline_policies\":[]}"
        "wildcard resource bound to role 'x'"))
    ("attached inline policy denies"
     . ("{\"role_permissions\":[],\"inline_policies\":[{\"principal\":\"p\",\"attached\":true}]}"
        "inline IAM policy attached to principal 'p'"))
    ("missing section denies"
     . ("{\"inline_policies\":[]}"
        "input missing required section 'role_permissions'"))
    ("null section denies"
     . ("{\"role_permissions\":null,\"inline_policies\":[]}"
        "input section 'role_permissions' is null"))
    ("empty convenience object fails closed"
     . ("{}"
        "input missing required section 'role_permissions'"))
    ("service wildcard on scoped resource allows"
     . ("{\"role_permissions\":[{\"role\":\"ops\",\"actions\":[\"ec2:*\"],\"resources\":[\"arn:aws:ec2:*:*:instance/*\"]}],\"inline_policies\":[]}"
        nil))))

(defun command-self-test (options)
  (declare (ignore options))
  (let ((failures 0))
    (loop for (name . (text expectation)) in +self-tests+
          do (let* ((messages (ipac-policy:deny-messages (fixture text)))
                    (passed (if (null expectation)
                                (null messages)
                                (some (lambda (message)
                                        (search expectation message :test #'char=))
                                      messages))))
               (unless passed (incf failures))
               (write-line-to *standard-output* "~a  ~a"
                              (if passed "OK  " "FAIL") name)))
    (write-line-to *standard-output* "self-test: ~d/~d passed"
                   (- (length +self-tests+) failures) (length +self-tests+))
    (if (zerop failures) +exit-pass+ +exit-deny+)))

;;; ---------------------------------------------------------------------------
;;; Entry point
;;; ---------------------------------------------------------------------------

(defun normalize-command (command)
  (cond ((member command '("check") :test #'string=) :check)
        ((member command '("verify") :test #'string=) :verify)
        ((member command '("explain") :test #'string=) :explain)
        ((member command '("self-test" "self-test") :test #'string=) :self-test)
        ((member command '("version") :test #'string=) :version)
        ((member command '("help" "-h" "--help") :test #'string=) :help)
        (t nil)))

(defun run-main (arguments)
  "Run ARGUMENTS (a list of strings). Returns an exit code; never quits."
  (handler-case
      (%run-main arguments)
    (cli-exit (c) (cli-exit-code c))))

(defun %run-main (arguments)
  (let* ((first (first arguments))
         (command (and first (normalize-command first))))
    (cond ((null first)
           (write-string (usage-string) *standard-output*)
           +exit-error+)
          ((eq command :help)
           (write-string (usage-string) *standard-output*)
           (finish-output *standard-output*)
           +exit-pass+)
          ((eq command :version)
           (print-version)
           +exit-pass+)
          ((eq command :self-test)
           (command-self-test (parse-options (rest arguments))))
          ((eq command :check)
           (command-check (second arguments) (parse-options (cddr arguments))))
          ((eq command :explain)
           (command-explain (second arguments) (parse-options (cddr arguments))))
          ((eq command :verify)
           (command-verify (second arguments) (parse-options (cddr arguments))))
          (t
           ;; A bare path is treated as `check PATH` so the common
           ;; `identity-policy-as-code plan.json` invocation works.
           (if (uiop:file-exists-p first)
               (command-check first (parse-options (rest arguments)))
               (progn
                 (error-line "error: unknown command '~a'" first)
                 (error-line "Run '~a --help' for usage." +program-name+)
                 +exit-error+))))))

(defun main ()
  "Process command-line arguments and exit with the documented code."
  (let ((code (handler-case
                  (run-main (uiop:command-line-arguments))
                (cli-exit (c) (cli-exit-code c))
                ;; Any uncaught condition is a runtime error, never an allow.
                ((or error) (condition)
                  (error-line "error: ~a" condition)
                  +exit-error+))))
    (finish-output *standard-output*)
    (finish-output *error-output*)
    (uiop:quit code)))
