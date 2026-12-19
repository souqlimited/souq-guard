resource "aws_s3_bucket" "customer_exports" {
  bucket = "souq-demo-customer-exports"
  acl    = "public-read"
}

resource "aws_db_instance" "customers" {
  engine              = "postgres"
  publicly_accessible = true
  storage_encrypted   = false
}

resource "aws_security_group_rule" "ingress" {
  type        = "ingress"
  from_port   = 5432
  to_port     = 5432
  protocol    = "tcp"
  cidr_blocks = ["0.0.0.0/0"]
}
