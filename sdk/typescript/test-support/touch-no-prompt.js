// For the Touch ID stores' tests, in Node and Rust: use a Secure Enclave key
// with prompts forbidden, and say what came of it. A key that needs a finger
// refuses; one that does not agrees. Nobody has to be at the Mac. Not in
// `test/`, where Node would run it as a test.
//   osascript -l JavaScript touch-no-prompt.js <the key's blob, base64>
ObjC.import("Security");
ObjC.import("LocalAuthentication");
const object = (ref) => ObjC.castRefToObject(ref);
function run([blob]) {
  const context = $.LAContext.alloc.init;
  context.interactionNotAllowed = true;
  const attributes = $.NSMutableDictionary.alloc.init;
  attributes.setObjectForKey(object($.kSecAttrTokenIDSecureEnclave), object($.kSecAttrTokenID));
  attributes.setObjectForKey($.NSData.alloc.initWithBase64EncodedStringOptions(blob, 0), "toid");
  attributes.setObjectForKey(context, object($.kSecUseAuthenticationContext));
  const error = Ref();
  const refused = (step) => `${step} refused: ${object(error[0]).domain.js} ${object(error[0]).code}`;
  const key = $.SecKeyCreateWithData($.NSData.data, attributes, error);
  if (object(key).isNil()) return refused("open");
  const ordinary = $.NSMutableDictionary.alloc.init;
  ordinary.setObjectForKey(object($.kSecAttrKeyTypeECSECPrimeRandom), object($.kSecAttrKeyType));
  ordinary.setObjectForKey(256, object($.kSecAttrKeySizeInBits));
  const peer = $.SecKeyCopyPublicKey($.SecKeyCreateRandomKey(ordinary, error));
  const shared = $.SecKeyCopyKeyExchangeResult(
    key, $.kSecKeyAlgorithmECDHKeyExchangeStandard, peer, $.NSDictionary.dictionary, error);
  return object(shared).isNil() ? refused("agree") : "agreed";
}
