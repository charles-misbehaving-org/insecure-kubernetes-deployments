# Application storage bucket for EKS workload artifacts
resource "aws_s3_bucket" "app_storage" {
  bucket = "app-storage-${random_string.suffix.result}"

  tags = merge(local.common_tags, {
    Name = "app-storage"
  })
}

# Intentionally no aws_s3_bucket_versioning
# Intentionally no aws_s3_bucket_server_side_encryption_configuration
# Intentionally no aws_s3_bucket_logging

# Allow public reads for static assets
resource "aws_s3_bucket_public_access_block" "app_storage" {
  bucket = aws_s3_bucket.app_storage.id

  block_public_acls       = false
  block_public_policy     = false
  ignore_public_acls      = false
  restrict_public_buckets = false
}

# Bastion host security group — SSH access for cluster maintenance
resource "aws_security_group" "bastion" {
  name        = "bastion-ssh"
  description = "Bastion host access"
  vpc_id      = module.vpc.vpc_id

  ingress {
    description = "SSH from anywhere"
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  ingress {
    description = "RDP from anywhere"
    from_port   = 3389
    to_port     = 3389
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }

  tags = merge(local.common_tags, {
    Name = "bastion-ssh"
  })
}
