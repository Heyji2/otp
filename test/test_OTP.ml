open Otp
open OUnit2

(* hex string to byte string 
   "0b0b" => "\011\011"
*)
let hstr2bstr h = 
  String.of_bytes (Hex.to_bytes (`Hex h))

(* byte string to hex string *)
let bstr2hstr b = 
  Hex.show (Hex.of_bytes b)

(* string to hex string *)
let str2hstr s = 
  Hex.show (Hex.of_bytes (String.to_bytes s))

(* Test vector and output 
  key    : "0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b"
  data   : "Hi There" 
  result : "b617318655057264e28bc0b6fb378c8ef146be00" *)
let test_hmac_sha1 key data output ctxt = 
  let hmac = Core.hmac_sha1 key (Counter (String.to_bytes data)) in 
  let hmac_b = String.to_bytes hmac in 
  assert_equal ~ctxt:ctxt ~cmp:(fun a b -> (String.compare a b)=0) ~printer:(fun x -> x) output (bstr2hstr hmac_b)  

let test_totp time digits nb_digits ctxt = 
  let steps = Stdint.Uint64.div (Stdint.Uint64.of_int64 time) (Stdint.Uint64.of_int 30) in 
  let b = Bytes.create 8 in 
  let () = Stdint.Uint64.to_bytes_big_endian steps b 0 in 
  let c = Otp.Counter b in 
  let k = "12345678901234567890" in 
  let hmac = Otp.Core.hmac_sha1 k c in  
  let d = Otp.Core.dynamic_truncation hmac nb_digits in 
  assert_equal ~ctxt:ctxt ~cmp:(Int.equal) ~printer:string_of_int digits d  

let test_authenticator ctxt = 
  let rng = Cryptokit.Random.secure_rng in 
  let s = generate_secret rng in 
  let v = generate_totp_uri "Test_totp" s "www.test.totp" in 
  let file = open_out "test.html" in 
  let fmt = Format.formatter_of_out_channel file in 
  let () = Format.fprintf fmt "<html><head></head><body><h1>TOTP QRCode</h1>%s</body></html>" (Otp.uri2qrcode v) in 
  let () = Format.pp_print_flush fmt () in 
  let () = close_out file in 
  let () = print_endline "\nOpen test.html and scann the QRCode with an OTP client (like Microsoft Authenticator) and enter the totp code for www.test.totp : " in
  let code = read_line () in 
  let digits = Int32.to_int (Int32.of_string code) in  
  let c = totp_counter () in 
  let r = verify s c digits in
  let () = assert_equal 
      ~ctxt:    ctxt 
      ~cmp:    (fun r1 r2 -> match (r1,r2) with 
                             | Result.Ok _, Result.Ok _ -> true 
                              | _ -> false ) 
      ~printer:(fun x -> match x with 
                         | Result.Error e -> e 
                         | Result.Ok d -> string_of_int d) 
      r
      (Result.Ok digits) 
      
    in 
  match r with 
  | Result.Error e -> print_endline e 
  | Result.Ok resync -> Printf.printf "Valid code. Drift : %d steps" resync  

let rfc_secret = "12345678901234567890"

let rfc_counter time = 
  let t = Stdint.Uint64.sub (Stdint.Uint64.of_float @@ Float.trunc @@ (Unix.time ())) (Stdint.Uint64.of_int64 time) in 
  Otp.totp_counter ~t0:t ~drift:Stdint.Uint64.zero ()

let print_result = function 
  | Result.Ok d -> Printf.sprintf "Ok %d" d
  | Result.Error e -> e

let test_verify_ok time digits nb_digits ctxt = 
  let c = rfc_counter time in 
  let r = Otp.verify ~nb_digits rfc_secret c digits in 
  assert_equal ~ctxt ~printer:print_result (Result.Ok 0) r

let test_verify_drift ctxt = 
  let c = rfc_counter 59L in 
  let d = Otp.Core.hotp rfc_secret (Otp.Core.increment (Otp.Core.increment c)) in 
  let r = Otp.verify ~threshold:3 rfc_secret c d in 
  assert_equal ~ctxt ~printer:print_result (Result.Ok 2) r

let test_verify_invalid_code ctxt = 
  let c = rfc_counter 59L in 
  let d = (Otp.Core.hotp rfc_secret c + 1) mod 1000000 in 
  let r = Otp.verify ~threshold:3 rfc_secret c d in 
  assert_equal ~ctxt ~printer:print_result (Result.Error "Invalid code") r

let test_verify_invalid_digit ctxt = 
  let c = rfc_counter 59L in 
  let r = Otp.verify rfc_secret c 1000000 in 
  assert_equal ~ctxt ~printer:print_result 
    (Result.Error "Invalid digit. Must be positive and less than 1000000") r

let test_increment_preserves_counter ctxt = 
  let c = rfc_counter 59L in 
  let before = Otp.Core.c2is c in 
  let c' = Otp.Core.increment c in 
  assert_equal ~ctxt before (Otp.Core.c2is c) ;
  assert_equal ~ctxt (string_of_int (int_of_string before + 1)) (Otp.Core.c2is c')

let test_totp_counter_clamps_drift ctxt = 
  let t0 = Stdint.Uint64.of_float @@ Float.trunc @@ Unix.time () in 
  let c = Otp.totp_counter ~t0 ~drift:(Stdint.Uint64.of_int 5) () in 
  assert_equal ~ctxt "0" (Otp.Core.c2is c)

let test_totp_counter_future_t0 ctxt = 
  let now = Stdint.Uint64.of_float @@ Float.trunc @@ Unix.time () in 
  let t0 = Stdint.Uint64.add now (Stdint.Uint64.of_int 3600) in 
  let raised = 
    try ignore (Otp.totp_counter ~t0 ~drift:Stdint.Uint64.zero ()); false 
    with Invalid_argument _ -> true 
  in 
  assert_equal ~ctxt ~printer:string_of_bool true raised

let suite = 
  "otp suite">:::
    ["hmac sha1 test 1">:: test_hmac_sha1 (hstr2bstr "0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b") 
                                          "Hi There" 
                                          "b617318655057264e28bc0b6fb378c8ef146be00";
     "hmac sha1 test 2">:: test_hmac_sha1 "Jefe" 
                                          "what do ya want for nothing?" 
                                          "effcdf6ae5eb2fa2d27416d5f184df9c259a7c79";
     "hmac sha1 test 3">:: test_hmac_sha1 (hstr2bstr "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa") 
                                          (hstr2bstr (String.make 100 'd')) 
                                          "125d7342b9ac11cd91a39af48aa17b4f63f175d3";
     "hmac sha1 test 4">:: test_hmac_sha1 (hstr2bstr "0102030405060708090a0b0c0d0e0f10111213141516171819") 
                                          (hstr2bstr (String.concat "" (List.init 50 (fun _ -> "cd")))) 
                                          "4c9007f4026250c6bc8414f9bf50c86c2d7235da";
     "hmac sha1 test 5">:: test_hmac_sha1 (hstr2bstr "0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c")
                                          "Test With Truncation"
                                          "4c1a03424b55e07fe7f27be1d58bb9324a9a5a04";
     "hmac sha1 test 6">:: test_hmac_sha1 (hstr2bstr (String.concat "" (List.init 80 (fun _ -> "aa"))))
                                          "Test Using Larger Than Block-Size Key - Hash Key First"
                                          "aa4ae5e15272d00e95705637ce8a3b55ed402112";
     "hmac sha1 test 7">:: test_hmac_sha1 (hstr2bstr (String.concat "" (List.init 80 (fun _ -> "aa"))))
                                          "Test Using Larger Than Block-Size Key and Larger Than One Block-Size Data"
                                          "e8e99d0f45237d786d6bbaa7965c7808bbff1a91";
      "hmac sha1 test 8">:: test_hmac_sha1 (hstr2bstr (String.concat "" (List.init 80 (fun _ -> "aa"))))
                                          "Test Using Larger Than Block-Size Key - Hash Key First"
                                          "aa4ae5e15272d00e95705637ce8a3b55ed402112";
      "hmac sha1 test 9">:: test_hmac_sha1 (hstr2bstr (String.concat "" (List.init 80 (fun _ -> "aa"))))
                                          "Test Using Larger Than Block-Size Key and Larger Than One Block-Size Data"
                                          "e8e99d0f45237d786d6bbaa7965c7808bbff1a91";
      "totp test 1">:: test_totp 59L          94287082 8; 
      "totp test 2">:: test_totp 1111111109L  07081804 8;
      "totp test 3">:: test_totp 1111111111L  14050471 8;
      "totp test 4">:: test_totp 1234567890L  89005924 8;
      "totp test 5">:: test_totp 2000000000L  69279037 8;
      "totp test 6">:: test_totp 20000000000L 65353130 8;
      "totp test 7">:: test_totp 1111111109L  081804 6;
      "totp test 8">:: test_totp 1111111111L  050471 6;
      "totp test 9">:: test_totp 1234567890L  005924 6;
      "verify totp 8 digits leading zero">:: test_verify_ok 1111111109L 07081804 8;
      "verify totp 6 digits leading zero">:: test_verify_ok 1234567890L 005924 6;
      "verify drift custom threshold">:: test_verify_drift;
      "verify invalid code">:: test_verify_invalid_code;
      "verify invalid digit">:: test_verify_invalid_digit;
      "increment preserves input counter">:: test_increment_preserves_counter;
      "totp counter clamps drift">:: test_totp_counter_clamps_drift;
      "totp counter rejects future t0">:: test_totp_counter_future_t0;
      (*"authenticator test 1">:: test_authenticator;*) (* <= dynamic test that cannot be included into a test suite. But you can run it on your own to see how it works. If so, don't run it from dune but directly by calling the executable otherwise dune will forward stdin *)
    ]



   
let () = 
  run_test_tt_main suite



