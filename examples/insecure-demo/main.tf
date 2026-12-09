# INTENTIONALLY INSECURE demo infrastructure. Do not apply.
resource "aws_s3_bucket" "public" {
  bucket = "example-insecure-demo-bucket"
  acl    = "public-read"
}

resource "aws_security_group" "open_ssh" {
  name        = "open-ssh"
  description = "demo"

  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
