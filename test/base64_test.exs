defmodule Test.Base64 do
  use ExUnit.Case, async: true

  alias ExUid2.Base64

  test "decodes both alphabets, with or without the padding" do
    bin = <<0xFB, 0xFF, 0xBF, 0x61>>

    for opts <- [%{}, %{padding: false}, %{mode: :urlsafe}, %{mode: :urlsafe, padding: false}] do
      assert Base64.decode(:base64.encode(bin, opts)) == bin
    end
  end

  test "decodes mixed alphabets" do
    assert Base64.decode("-_+/") == <<0xFB, 0xFF, 0xBF>>
  end

  test "encodes in the standard alphabet, with the padding" do
    assert Base64.encode(<<0xFB, 0xFF, 0xBF, 0x61>>) == "+/+/YQ=="
  end

  test "returns an error for invalid base64" do
    assert Base64.decode("A") == {:error, :invalid_base64}
    assert Base64.decode("AA!A") == {:error, :invalid_base64}
  end
end
