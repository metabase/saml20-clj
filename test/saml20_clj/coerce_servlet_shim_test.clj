(ns saml20-clj.coerce-servlet-shim-test
  "The ring request -> servlet request shim that OpenSAML 5.3.0's decoders read parameters through."
  (:require [clojure.test :refer [deftest is testing]]
            [java-time.api :as t]
            [saml20-clj.coerce :as coerce]
            [saml20-clj.sp.response :as response]
            [saml20-clj.test :as test])
  (:import jakarta.servlet.http.HttpServletRequest
           org.opensaml.messaging.decoder.MessageDecodingException
           org.opensaml.saml.saml2.core.Response))

(def ^:private signed-control
  (slurp "test/saml20_clj/test/response-with-signed-assertion.xml"))

(def ^:private validation-options
  {:issuer         "idp.example.com"
   :acs-url        "http://sp.example.com/demo1/index.php?acs"
   :request-id     "ONELOGIN_4fee3b046395c4e751011e97f8900b5273d56685"
   :idp-cert       test/idp-cert
   :sp-private-key test/sp-private-key})

(defn- validate [request]
  (t/with-clock (t/mock-clock (t/instant "2020-09-24T00:00:00.000Z"))
    (response/validate-response request validation-options)))

(defn- servlet-request ^HttpServletRequest [request]
  (.get (coerce/ring-request->HttpServletRequestSupplier request)))

(def ^:private saml-response
  (get-in (test/ring-response-post signed-control) [:params :SAMLResponse]))

(deftest parameter-lookup-test
  (testing "keyword and string keys are both exposed under their string name"
    (let [request (servlet-request {:params {:SAMLResponse "a" "RelayState" "b"}})]
      (is (= "a" (.getParameter request "SAMLResponse")))
      (is (= "b" (.getParameter request "RelayState")))
      (is (= ["a"] (vec (.getParameterValues request "SAMLResponse"))))
      (is (= #{"SAMLResponse" "RelayState"} (set (keys (.getParameterMap request)))))))
  (testing "a nested or non-string param is left out instead of failing the request"
    (let [request (servlet-request {:params {:SAMLResponse "a" :nested {:b "c"} :upload {:tempfile "x"} :n 1}})]
      (is (= "a" (.getParameter request "SAMLResponse")))
      (is (nil? (.getParameter request "nested")))
      (is (= #{"SAMLResponse"} (set (keys (.getParameterMap request)))))))
  (testing "repeated values are all exposed"
    (is (= ["a" "b"] (vec (.getParameterValues (servlet-request {:params {:SAMLResponse ["a" "b"]}})
                                               "SAMLResponse"))))))

(deftest decoder-parameter-checks-test
  (testing "control: a single signed SAMLResponse is accepted, with string or keyword keys"
    (is (instance? Response (validate (test/ring-response-post signed-control))))
    (is (instance? Response (validate (update (test/ring-response-post signed-control)
                                              :params #(update-keys % name))))))
  (testing "a repeated SAMLResponse parameter is rejected"
    (is (thrown? MessageDecodingException
                 (validate (assoc-in (test/ring-response-post signed-control)
                                     [:params :SAMLResponse] [saml-response saml-response])))))
  (testing "SAMLRequest and SAMLResponse together are rejected"
    (is (thrown? MessageDecodingException
                 (validate (assoc-in (test/ring-response-post signed-control)
                                     [:params :SAMLRequest] saml-response))))))
