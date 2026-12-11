"use client";

import { useRouter } from "next/navigation";
import { useState } from "react";

import {
  ApiConfigError, ApiHttpError, ApiNetworkError, ApiRequestTimeoutError, submitUpload, type UploadMode,
} from "@/lib/api";
import { CONFIG_ERROR_MESSAGE, getErrorMessage, NETWORK_ERROR_MESSAGE } from "@/lib/error-messages";
import { resultHref } from "@/lib/recheck";

// Upload convenience pre-check (the backend enforces authoritative caps).
const UPLOAD_SINGLE_FILE_LIMIT = 25 * 1024 * 1024;
const UPLOAD_TOTAL_LIMIT = 200 * 1024 * 1024;
const UPLOAD_FILE_COUNT_LIMIT = 2000;

export function useProjectUpload(baseline: string | null) {
  const router = useRouter();
  const [archiveFile, setArchiveFile] = useState<File | null>(null);
  const [folderFiles, setFolderFiles] = useState<File[]>([]);
  const [uploading, setUploading] = useState(false);
  const [uploadError, setUploadError] = useState<string | null>(null);

  const handleArchivePick = (e: React.ChangeEvent<HTMLInputElement>) => {
    const picked = e.target.files?.[0] ?? null;
    setArchiveFile(picked);
    setFolderFiles([]);
    setUploadError(null);
  };

  const handleFolderPick = (e: React.ChangeEvent<HTMLInputElement>) => {
    const picked = e.target.files ? Array.from(e.target.files) : [];
    setFolderFiles(picked);
    setArchiveFile(null);
    setUploadError(null);
  };

  const handleUpload = async () => {
    const mode: UploadMode = archiveFile ? "archive" : "folder";
    const files = archiveFile ? [archiveFile] : folderFiles;
    if (!files.length || uploading) return;

    // Convenience pre-checks — the backend caps are authoritative.
    const total = files.reduce((sum, f) => sum + f.size, 0);
    if (files.some((f) => f.size > UPLOAD_SINGLE_FILE_LIMIT)) {
      setUploadError("单个文件不能超过 25MB，请压缩或拆分后重试。");
      return;
    }
    if (total > UPLOAD_TOTAL_LIMIT) {
      setUploadError("上传内容总量不能超过 200MB，请精简后重试。");
      return;
    }
    if (files.length > UPLOAD_FILE_COUNT_LIMIT) {
      setUploadError("文件数量不能超过 2000 个，请精简后重试。");
      return;
    }

    setUploading(true);
    setUploadError(null);

    try {
      const response = await submitUpload(mode, files);
      router.push(resultHref(response.task_id, baseline));
    } catch (err) {
      if (err instanceof ApiConfigError) {
        setUploadError(CONFIG_ERROR_MESSAGE);
      } else if (err instanceof ApiHttpError) {
        setUploadError(getErrorMessage(err.errorCode));
      } else if (
        err instanceof ApiNetworkError ||
        err instanceof ApiRequestTimeoutError
      ) {
        setUploadError(NETWORK_ERROR_MESSAGE);
      } else {
        setUploadError(getErrorMessage(null));
      }
      setUploading(false);
    }
  };

  return {
    archiveFile, folderFiles, uploading, uploadError, handleArchivePick, handleFolderPick, handleUpload,
  };
}
