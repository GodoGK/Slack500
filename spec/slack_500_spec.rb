RSpec.describe Slack500 do
  it "has a version number" do
    expect(Slack500::VERSION).not_to be nil
  end

  describe ".mask" do
    it "masks Bearer tokens (OpenAI 401 の実例形式)" do
      text = 'the server responded with status 401 {"Authorization"=>"Bearer sk-MkpXXXXXXXXXXXXXXXXXXXXTH3y"}'
      expect(Slack500.mask(text)).not_to include('sk-Mkp')
    end

    it "masks key=value style passwords but keeps other values" do
      masked = Slack500.mask('password=hunter2&email=a@example.com')
      expect(masked).not_to include('hunter2')
      expect(masked).to include('a@example.com')
    end
  end

  describe ".filter_params" do
    it "filters sensitive keys recursively in JSON-like hashes" do
      body = { 'text' => 'こんにちは', 'api_key' => 'sk-abc', 'nested' => { 'password' => 'x', 'name' => 'ok' } }
      filtered = Slack500.filter_params(body)
      expect(filtered['api_key']).to eq(Slack500::FILTER_MASK)
      expect(filtered['nested']['password']).to eq(Slack500::FILTER_MASK)
      expect(filtered['nested']['name']).to eq('ok')
      expect(filtered['text']).to eq('こんにちは')
    end

    it "masks secrets inside string values" do
      filtered = Slack500.filter_params({ 'message' => 'key is sk-proj-abcdef1234567890' })
      expect(filtered['message']).not_to include('sk-proj')
    end

    it "truncates long string values" do
      filtered = Slack500.filter_params({ 'long' => 'あ' * 200 })
      expect(filtered['long'].length).to be <= 103
    end
  end
end
