const { PutObjectCommand, S3Client } = require("@aws-sdk/client-s3");

const s3 = new S3Client({ region: "eu-west-1" });

async function uploadReport(key, body) {
  await s3.send(new PutObjectCommand({ Bucket: "reports-bucket", Key: key, Body: body }));
}

module.exports = { uploadReport };
