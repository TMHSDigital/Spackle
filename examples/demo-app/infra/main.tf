terraform {
  required_version = ">= 1.5.0"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.0"
    }
  }
}

provider "aws" {
  region = "us-east-1"
}

resource "aws_s3_bucket" "attachments" {
  bucket = "fixture-lathboard-attachments"
}

resource "aws_s3_bucket_acl" "attachments" {
  bucket = aws_s3_bucket.attachments.id
  acl    = "public-read"
}

resource "aws_security_group" "notes" {
  name        = "lathboard"
  description = "lathboard instance"

  ingress {
    description = "ssh"
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

resource "aws_ebs_volume" "uploads" {
  availability_zone = "us-east-1a"
  size              = 20
  encrypted         = false

  tags = {
    Name = "lathboard-uploads"
  }
}
