# serving-export-v1: frozen CNN-LSTM serving bundle

## Files

| File | Origin | SHA256 | Status |
|---|---|---|---|
| m8-cnnlstm-weights.pt | research/third-source-m8-v1/private/ | 8824508398220c2af3abde2e9ad9c1e43cdd3ddf6d08c313b235397b6fcf1ab8 | unmodified copy, matches Amendment 7 section 3 |
| m8_model.py | research/third-source-m8-v1/scripts/ | b4c90d5f17e2155bed4478b24cce5a447cacd1686c2e79542910349de980f1ed | unmodified copy, matches Amendment 7 section 3 |
| cnn_score.py | research/third-source-m11a-v1/scripts/ | 932903482e9ccafb14a716e939224e2f651b99337395df4d496d6105dd942688 | unmodified copy, matches Amendment 7 section 3; reference only, needs the research manifest and paths to run |
| m2_common.py | research/scheme-normalization-v1/scripts/ | a48f3f070deeef38805ac5ed3fe94427a6d16bda8131119ff97101838e572092 | unmodified copy, matches final_score_manifest.json; reference only, imports baseline_common and cannot be imported here |
| normalize.py | new | ef723b26598e8d807a794cb24d92dbfd361b48192654effd3b633610215571e6 | standalone restatement of scheme_group, N and their three regexes from m2_common.py; output equal to m2_common.N on all 50 fixture URLs |
| serve_score.py | new | 5ea12ce4162d497d9a36fea31d9196cd53eeba5ef03df43dc33b266d0f826b81 | load and score helper that mirrors cnn_score.py (eval, no_grad, batches of 2048, sigmoid, float32) |
| parity_fixture.csv | new | b1fe76d38c249ca10d50f4a5298d94f9ef974c8980f7dfa962ef8e105026c4e7 | 50 URLs, CPU float32 scores |
| parity_fixture_mps.csv | new | d475836e05a2ca20f2e7eae35a91fef6f2518158ff2c18cc5ec8e5bf93e2a405 | same 50 URLs, MPS float32 scores |

## Contract

- Cutoff: 0.8440940976142883. Verdict is phishing when score >= cutoff (final_score.py, verdicts_from_scores).
- Input: the normalized string N(u) computed from the raw URL. N removes a leading http:// or https:// (case-insensitive) and one leading www. (case-insensitive); strings starting with // or with another scheme are left unchanged; scheme-less strings only lose a leading www. Case is otherwise preserved. The app passes the raw URL to N, never an already normalized one.
- Tokenization (m8_model.tokenize): characters with code 32 to 126 map to ord(c) - 30 (ids 2 to 96); any other character maps to 1; 0 is padding. Truncate to the first 256 characters (code points), right-pad with 0 to exactly 256. Vocabulary size 97.
- Maximum length: 256 characters.
- Output: sigmoid of one logit, float32, range (0, 1).
- Weights format: a plain state_dict saved by torch.save and loaded with torch.load(weights_only=True), then load_state_dict into m8_model.build_model().
- Architecture: Embedding(97, 32, padding_idx 0), Conv1d(32, 128, 5, padding 2), ReLU, MaxPool1d(2), bidirectional LSTM(128, 64), max over time, Linear(128, 64), ReLU, Dropout(0.3), Linear(64, 1). Eval mode, no masking, no packing.
- Versions of the frozen run (final_score_manifest.json): torch 2.15.0, numpy 2.4.4, python 3.11.8. Parity fixture produced with torch 2.15.0 and numpy 2.4.4 from the research m8 venv.
- Training device MPS (m8_train.log). Scoring device in the harness defaults to MPS; dry-run logs show scoring on MPS.

## Parity

- Fixture URLs are synthetic or public examples (reserved .invalid, example.* and documentation IP ranges, plus well-known public sites). None comes from a dataset.
- CPU and MPS maximum absolute score difference: 1.1920928955078125e-07 (mean 1.28e-08). No verdict differs at the cutoff.
- A second CPU run was bit-identical.

## Frozen-scorer check

- parity_fixture_frozen.csv, SHA256 b1fe76d38c249ca10d50f4a5298d94f9ef974c8980f7dfa962ef8e105026c4e7. Produced by running the original third-source-m11a-v1/scripts/cnn_score.py with the real final_score_manifest.json (all file, weight and version hash checks passed), on CPU, with tokens built by m2_common.N and m8_model.tokenize as final_score.py does.
- Result against parity_fixture.csv: maximum absolute difference 0.0. The two files are byte-identical, and no verdict at the cutoff 0.8440940976142883 differs.
- parity_edge.csv, SHA256 bac889098c56c7a3d44395d7831c23588e78ac7d37c5465ce9a3b411e40520f9. Five edge URLs with the frozen result. Empty string, only https:// and only www. all normalize to an empty string and are Unknown (empty N(u) and extractor ValueError). The raw CNN score for an empty token row is 0.8150510191917419 and must not be used. The 512 character case scores not phishing and the mixed unicode case scores phishing.
- The harness does no trimming and no Unicode normalization before N(u): url_reader.py reads cells as str with no strip, writes JSON with ensure_ascii, and final_score.py passes the string straight to N.
